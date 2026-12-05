"""Traffic analysis: statistics, protocol recognition, frame segmentation by timing,
and line-problem hints (wrong baud, wrong parity, echo, noise)."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from .checksums import identify as identify_checksum
from .protocols import modbus, uss
from .util import printable_ratio, to_escaped

_NMEA = re.compile(rb"\$([A-Z]{2}[A-Z]{3}),[^*\r\n]*\*([0-9A-F]{2})")
_MODBUS_ASCII = re.compile(rb":([0-9A-F]{6,})\r\n")


def segment_by_gap(events: list[dict[str, Any]], gap_s: float) -> list[dict[str, Any]]:
    """Group rx/tx chunks into frames wherever the line was quiet longer than gap_s
    or the direction changed."""
    frames: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for e in events:
        if e["dir"] not in ("rx", "tx") or not e["data"]:
            continue
        if cur and e["dir"] == cur["dir"] and e["t"] - cur["t_end"] <= gap_s:
            cur["data"] += e["data"]
            cur["t_end"] = e["t"]
        else:
            if cur:
                frames.append(cur)
            cur = {"dir": e["dir"], "t": e["t"], "t_end": e["t"], "data": bytes(e["data"])}
    if cur:
        frames.append(cur)
    return frames


def _crc_table() -> list[int]:
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0xA001 if c & 1 else c >> 1
        t.append(c)
    return t


_CRC_T = _crc_table()


def find_modbus_rtu_frames(data: bytes, max_len: int = 256, limit_bytes: int = 8192) -> list[tuple[int, bytes]]:
    """Walk the stream and pick out byte runs that are valid Modbus RTU frames (CRC good).
    Only the last `limit_bytes` are searched."""
    base = max(0, len(data) - limit_bytes)
    data = data[base:]
    out = []
    i = 0
    n_data = len(data)
    while i < n_data - 3:
        hit = 0
        if data[i] <= 247 and (data[i + 1] & 0x7F) in modbus.FUNCTIONS:
            crc = 0xFFFF
            end = min(i + max_len, n_data)
            for j in range(i, end - 2):
                crc = (crc >> 8) ^ _CRC_T[(crc ^ data[j]) & 0xFF]
                if j - i >= 1 and data[j + 1] == (crc & 0xFF) and data[j + 2] == (crc >> 8):
                    hit = j + 3 - i
                    break
        if hit:
            out.append((base + i, data[i : i + hit]))
            i += hit
        else:
            i += 1
    return out


def describe_modbus_rtu(frame: bytes) -> str:
    unit, fc = frame[0], frame[1]
    if fc & 0x80:
        code = frame[2]
        return f"unit {unit} exception {code} ({modbus.EXCEPTIONS.get(code, ('?',))[0]}) to fc {fc & 0x7F}"
    name = modbus.FUNCTIONS.get(fc, "?")
    if fc in (1, 2, 3, 4) and len(frame) == 8:
        addr, cnt = int.from_bytes(frame[2:4], "big"), int.from_bytes(frame[4:6], "big")
        return f"unit {unit} {name} request addr {addr} count {cnt}"
    if fc in (3, 4) and len(frame) == 5 + frame[2]:
        regs = [int.from_bytes(frame[3 + 2 * k : 5 + 2 * k], "big") for k in range(frame[2] // 2)]
        return f"unit {unit} {name} reply {regs}"
    if fc == 6 and len(frame) == 8:
        return f"unit {unit} write register {int.from_bytes(frame[2:4], 'big')} = {int.from_bytes(frame[4:6], 'big')}"
    return f"unit {unit} {name}"


_RECOGNIZER_MODULES = ("recognize_scada", "recognize_instruments")


def _extra_recognizers(data: bytes) -> list[dict[str, Any]]:
    """Protocol recognizers contributed by protocol groups: protocols/recognize_*.py with recognize(data) -> list[dict]."""
    import importlib

    found: list[dict[str, Any]] = []
    for name in _RECOGNIZER_MODULES:
        try:
            mod = importlib.import_module(f"wirepilot.protocols.{name}")
        except ImportError:
            continue
        try:
            found.extend(mod.recognize(data[-8192:]))
        except Exception as e:  # a recognizer bug must not break analysis
            found.append({"protocol": f"({name} failed: {e!r})"})
    return found


def analyze_bytes(data: bytes) -> dict[str, Any]:
    """Recognise what a block of received bytes is and what might be wrong with the line."""
    out: dict[str, Any] = {"length": len(data)}
    if not data:
        out["findings"] = ["No data received. Check: device powered, TX/RX (or A/B) wiring, correct port, common ground, and whether the device only answers when polled."]
        return out
    counts = Counter(data)
    pr = printable_ratio(data)
    out["printable_ratio"] = round(pr, 3)
    out["distinct_bytes"] = len(counts)
    out["top_bytes"] = [{"byte": f"0x{b:02X}", "count": c} for b, c in counts.most_common(8)]
    high = sum(c for b, c in counts.items() if b >= 0x80) / len(data)
    out["high_bit_ratio"] = round(high, 3)
    endings = {"CRLF": data.count(b"\r\n"), "LF": data.count(b"\n") - data.count(b"\r\n"), "CR": data.count(b"\r") - data.count(b"\r\n")}
    out["line_endings"] = {k: v for k, v in endings.items() if v}

    detected: list[dict[str, Any]] = []
    findings: list[str] = []

    rtu = find_modbus_rtu_frames(data)
    if rtu:
        covered = sum(len(f) for _, f in rtu)
        detected.append(
            {
                "protocol": "Modbus RTU",
                "frames": len(rtu),
                "coverage": round(covered / len(data), 3),
                "units": sorted({f[0] for _, f in rtu}),
                "examples": [{"offset": o, "hex": f.hex(" "), "meaning": describe_modbus_rtu(f)} for o, f in rtu[:5]],
            }
        )
    asc = _MODBUS_ASCII.findall(data)
    valid_ascii = []
    for h in asc:
        try:
            if len(h) % 2 == 0:
                raw = bytes.fromhex(h.decode())
                if (-sum(raw[:-1])) & 0xFF == raw[-1]:
                    valid_ascii.append(raw)
        except ValueError:
            pass
    if valid_ascii:
        detected.append({"protocol": "Modbus ASCII", "frames": len(valid_ascii), "units": sorted({r[0] for r in valid_ascii})})
    nmea = _NMEA.findall(data)
    if nmea:
        detected.append({"protocol": "NMEA 0183", "sentences": len(nmea), "types": sorted({n[0].decode() for n in nmea})})
    # USS: STX LGE ... BCC
    uss_frames = []
    for i in range(len(data) - 4):
        if data[i] == uss.STX:
            n = data[i + 1] + 2
            if 6 <= n <= 64 and i + n <= len(data):
                try:
                    uss_frames.append(uss.parse(data[i : i + n]))
                except ValueError:
                    pass
    if uss_frames:
        detected.append({"protocol": "Siemens USS", "frames": len(uss_frames), "example": uss_frames[0]})
    if pr > 0.9 and not nmea:
        lines = [ln for ln in re.split(rb"\r\n|\n|\r", data) if ln.strip()]
        kind = "ASCII text"
        sample = [to_escaped(ln)[:120] for ln in lines[:5]]
        if any(re.match(rb"^[+-]?\d+(\.\d+)?([eE][+-]?\d+)?$", ln.strip()) for ln in lines) or any(b"," in ln and ln.count(b",") >= 3 for ln in lines[:3]):
            kind = "ASCII text (numeric replies / SCPI-like)"
        if any(ln.strip().upper().startswith((b"AT", b"OK", b"ERROR")) for ln in lines):
            kind = "AT command dialogue"
        detected.append({"protocol": kind, "lines": len(lines), "sample": sample})

    detected.extend(_extra_recognizers(data))

    # Line problems
    if not detected:
        if len(counts) <= 4 and set(counts) <= {0x00, 0xFF, 0x80, 0xF8, 0xFE, 0xE0, 0xF0, 0xC0, 0x7F}:
            findings.append("Bytes are mostly 0x00/0xFF/0x80/0xF8-style values: typical of a large baud-rate mismatch, a break condition, or reading a line with inverted polarity (swap A/B on RS-485).")
        elif high > 0.3 and pr < 0.6:
            findings.append("Many bytes with the high bit set and no recognisable framing: likely wrong baud rate or wrong parity/data bits (7E1 data read as 8N1 shows high-bit noise). Run autobaud.")
        elif pr > 0.6:
            findings.append("Mostly printable but not clean text: a near-miss baud rate or parity, or a protocol with embedded binary.")
        else:
            matches = identify_checksum(data[:64]) if len(data) <= 64 else []
            if matches:
                findings.append(f"Unknown binary framing; the block validates as {matches[0]['algorithm']} ({matches[0]['byte_order']} endian): a vendor protocol using that check.")
            else:
                findings.append("Binary data without a recognised protocol. Try segmenting by timing (gap) and checksum identification on single frames.")
    out["detected"] = detected
    out["findings"] = findings
    return out


def analyze_events(events: list[dict[str, Any]], baudrate: int | None = None, gap_s: float | None = None) -> dict[str, Any]:
    """Analyse a traffic log (from a Connection or a saved capture)."""
    rx = b"".join(e["data"] for e in events if e["dir"] == "rx")
    tx = b"".join(e["data"] for e in events if e["dir"] == "tx")
    if gap_s is None:
        gap_s = max(3.5 * 11 / baudrate, 0.002) if baudrate else 0.01
    frames = segment_by_gap(events, gap_s)
    out: dict[str, Any] = {
        "events": len(events),
        "rx_bytes": len(rx),
        "tx_bytes": len(tx),
        "errors": [e["meta"].get("text") for e in events if e["dir"] == "error"][-5:],
        "segment_gap_ms": round(gap_s * 1000, 2),
        "frames": len(frames),
        "rx_analysis": analyze_bytes(rx),
    }
    # Request/response timing: time from each tx frame to the next rx frame.
    lat = []
    for a, b in zip(frames, frames[1:]):
        if a["dir"] == "tx" and b["dir"] == "rx":
            lat.append((b["t"] - a["t_end"]) * 1000)
    if lat:
        out["response_time_ms"] = {"count": len(lat), "min": round(min(lat), 1), "avg": round(sum(lat) / len(lat), 1), "max": round(max(lat), 1)}
    tx_n = sum(1 for f in frames if f["dir"] == "tx")
    if tx_n and not rx:
        out["rx_analysis"]["findings"].insert(0, f"{tx_n} transmissions and no reply at all: wiring (TX/RX swapped, A/B swapped), wrong unit/node address, wrong baud, missing ground, or RS-485 adapter not switching direction.")
    # Echo detection: rx frames identical to the preceding tx frame.
    echoes = sum(1 for a, b in zip(frames, frames[1:]) if a["dir"] == "tx" and b["dir"] == "rx" and b["data"].startswith(a["data"]))
    if echoes:
        out["echo_frames"] = echoes
        out["rx_analysis"]["findings"].append(f"{echoes} replies start with an exact copy of the request: the adapter echoes (2-wire RS-485 without echo suppression). The terminal strips it in transact; when reading raw, ignore it.")
    out["frame_samples"] = [{"dir": f["dir"], "hex": f["data"][:64].hex(" "), "len": len(f["data"]), "ascii": to_escaped(f["data"][:64])} for f in frames[-12:]]
    return out
