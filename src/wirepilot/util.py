"""Byte parsing and formatting helpers shared by the CLI, the web UI and the MCP tools."""

from __future__ import annotations

import base64
import re
import string

_HEX_CLEAN = re.compile(r"0x|[\s,:;\-_]", re.IGNORECASE)
_PRINTABLE = set(bytes(string.printable, "ascii")) - set(b"\x0b\x0c")


def parse_data(text: str, fmt: str = "ascii") -> bytes:
    """Turn user text into bytes.

    fmt:
      ascii  - text with C escapes: \\r \\n \\t \\0 \\xHH \\\\
      hex    - "01 03 00 00 00 0A", "0x01,0x03", "0103" (separators and 0x ignored)
      base64 - standard base64
    """
    fmt = fmt.lower()
    if fmt == "hex":
        cleaned = _HEX_CLEAN.sub("", text)
        if len(cleaned) % 2:
            raise ValueError(f"hex string has an odd number of digits: {text!r}")
        return bytes.fromhex(cleaned)
    if fmt == "base64":
        return base64.b64decode(text)
    if fmt in ("ascii", "text", "escaped"):
        return _unescape(text)
    raise ValueError(f"unknown data format {fmt!r} (use ascii, hex or base64)")


def _unescape(text: str) -> bytes:
    out = bytearray()
    i = 0
    simple = {"r": 13, "n": 10, "t": 9, "0": 0, "\\": 92, "a": 7, "b": 8, "e": 27, "'": 39, '"': 34}
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text):
            n = text[i + 1]
            if n in ("x", "X") and re.fullmatch(r"[0-9a-fA-F]{2}", text[i + 2 : i + 4]):
                out.append(int(text[i + 2 : i + 4], 16))
                i += 4
                continue
            if n in simple:
                out.append(simple[n])
                i += 2
                continue
        out.extend(c.encode("utf-8"))
        i += 1
    return bytes(out)


def to_hex(data: bytes, sep: str = " ") -> str:
    return data.hex(sep) if sep else data.hex()


def to_escaped(data: bytes) -> str:
    """Printable ASCII as-is, everything else as \\r, \\n, \\t or \\xHH."""
    out = []
    for b in data:
        if b == 13:
            out.append("\\r")
        elif b == 10:
            out.append("\\n")
        elif b == 9:
            out.append("\\t")
        elif b == 92:
            out.append("\\\\")
        elif 32 <= b < 127:
            out.append(chr(b))
        else:
            out.append(f"\\x{b:02x}")
    return "".join(out)


def hexdump(data: bytes, width: int = 16, offset: int = 0) -> str:
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i : i + width]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset + i:08x}  {hx:<{width * 3 - 1}}  {asc}")
    return "\n".join(lines)


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(1 for b in data if b in _PRINTABLE) / len(data)


def render(data: bytes, fmt: str = "both") -> dict:
    """Standard representation of a chunk of bytes in tool results."""
    out: dict = {"len": len(data)}
    if fmt in ("hex", "both"):
        out["hex"] = to_hex(data)
    if fmt in ("ascii", "both"):
        out["ascii"] = to_escaped(data)
    if fmt == "base64":
        out["base64"] = base64.b64encode(data).decode()
    return out
