"""Recognise instrument / meter / field-device protocols in captured bytes.

recognize(data) -> list of {"protocol", "frames", "confidence", "examples", ...} entries in
the same style as analysis.analyze_bytes()["detected"]. Covered: HART, M-Bus, IEC 62056-21,
SDI-12, LIN, DMX512 (and Enttec DMX USB Pro messages), Telnet negotiation.

Each detector needs structure that random data rarely has (valid checksums, parity, fixed
delimiters); weak heuristics are labelled confidence "low".
"""

from __future__ import annotations

import re
from typing import Any

from . import dmx512, hart, iec62056, lin, mbus, telnet

_MAX_EXAMPLES = 3


def _hart(data: bytes) -> dict[str, Any] | None:
    frames = [f for f in hart.find_frames(data, min_preambles=3) if f["checksum_ok"]]
    if not frames:
        return None
    ex = []
    for f in frames[:_MAX_EXAMPLES]:
        e: dict[str, Any] = {"offset": f["offset"], "hex": f["raw"].hex(" "), "type": f["frame_type"], "address": f["address"], "command": f["command"]}
        if "response_code" in f:
            e["response"] = hart.decode_response_code(f["response_code"])["text"]
        ex.append(e)
    return {"protocol": "HART", "frames": len(frames), "confidence": "high", "commands": sorted({f["command"] for f in frames}), "examples": ex, "line": "1200 baud 8O1 via HART modem"}


def _mbus(data: bytes) -> dict[str, Any] | None:
    tel = mbus.find_telegrams(data)
    # short frames: C must be a known master function to avoid matching random 0x10 .. 0x16
    tel = [t for t in tel if t["type"] != "short" or t["c"] in (0x40, 0x5A, 0x5B, 0x7A, 0x7B, 0x53, 0x73)]
    if not tel:
        return None
    ex = []
    for t in tel[:_MAX_EXAMPLES]:
        raw = t.get("raw") or bytes([0x10, t["c"], t["a"], (t["c"] + t["a"]) & 0xFF, 0x16])
        e: dict[str, Any] = {"offset": t["offset"], "hex": raw[:48].hex(" ")}
        try:
            d = mbus.decode_hex(raw)
            e["decoded"] = {k: d[k] for k in ("type", "c", "address", "id", "manufacturer", "medium") if k in d}
        except Exception as err:  # decoding is best effort
            e["decode_error"] = str(err)
        ex.append(e)
    longs = sum(1 for t in tel if t["type"] != "short")
    return {"protocol": "M-Bus (EN 13757)", "frames": len(tel), "long_frames": longs, "confidence": "high" if longs or len(tel) > 1 else "medium", "examples": ex, "line": "2400 (or 300) baud 8E1"}


_IEC_REQ = re.compile(rb"/\?[0-9A-Za-z ]{0,32}!\r\n")
_IEC_ACK = re.compile(rb"\x06[0-2][0-9A-I][0-2]\r\n")


def _iec(data: bytes) -> dict[str, Any] | None:
    d7 = bytes(b & 0x7F for b in data)  # 7E1 data captured as 8N1 carries the parity bit
    reqs = _IEC_REQ.findall(d7)
    idents = []
    for m in re.finditer(rb"/[A-Za-z]{3}[0-9A-I](?:\\\d)?[^\r\n/]{1,40}\r\n", d7):
        if not m.group(0).startswith(b"/?"):
            idents.append(m)
    acks = _IEC_ACK.findall(d7)
    blocks = []
    for m in re.finditer(rb"\x02", d7):
        e = d7.find(b"\x03", m.end())
        if e < 0 or e + 1 >= len(d7):
            continue
        body = d7[m.end() : e + 1]
        if iec62056.bcc(body) == d7[e + 1] and re.search(rb"[0-9A-Z.:\-*]+\([^()]*\)", body):
            blocks.append((m.start(), d7[m.start() : e + 2]))
    obis_lines = re.findall(rb"(?m)^(?:\d+-\d+:)?[0-9A-F]{1,2}\.\d{1,2}\.\d{1,2}(?:\*\d+)?\([^()\r\n]*\)", d7)
    score = len(reqs) + len(idents) + len(acks) + 2 * len(blocks)
    if score == 0 and len(obis_lines) < 3:
        return None
    out: dict[str, Any] = {"protocol": "IEC 62056-21 (meter readout)", "frames": len(reqs) + len(idents) + len(acks) + len(blocks), "requests": len(reqs), "identifications": len(idents), "acks": len(acks), "data_blocks": len(blocks), "obis_lines": len(obis_lines)}
    out["confidence"] = "high" if blocks or (reqs and idents) else ("medium" if score else "low")
    ex: list[dict[str, Any]] = []
    for m in idents[:1]:
        try:
            ex.append({"offset": m.start(), "identification": iec62056.parse_identification(m.group(0))})
        except Exception:
            pass
    for off, blk in blocks[:1]:
        items = iec62056.parse_data_block(blk)["items"]
        ex.append({"offset": off, "items": items[:5]})
    if not blocks and obis_lines:
        ex.append({"obis_sample": [ln.decode("latin-1") for ln in obis_lines[:5]]})
    out["examples"] = ex
    out["line"] = "300 baud 7E1 start, then the baud rate in the ACK"
    return out


_SDI_CMD = re.compile(rb"(?<![0-9A-Za-z])([0-9A-Za-z])(?:I|M[C]?[1-9]?|C[C]?[1-9]?|D[0-9]|R[C]?[0-9]|V|A[0-9A-Za-z])?!")
_SDI_ID = re.compile(rb"([0-9A-Za-z])1[0-4][ -~]{8}[ -~]{6}[ -~]{3}[ -~]{0,13}\r\n")
_SDI_MEAS = re.compile(rb"(?<![0-9A-Za-z])([0-9A-Za-z])\d{3}\d{1,2}\r\n")
_SDI_DATA = re.compile(rb"(?<![0-9A-Za-z])([0-9A-Za-z])((?:[+-]\d+(?:\.\d+)?){1,9})[@-\x7f]{0,3}\r\n")


def _sdi12(data: bytes) -> dict[str, Any] | None:
    d7 = bytes(b & 0x7F for b in data)
    cmds = [m for m in _SDI_CMD.finditer(d7)]
    ids = _SDI_ID.findall(d7)
    meas = _SDI_MEAS.findall(d7)
    vals = _SDI_DATA.findall(d7)
    replies = len(ids) + len(meas) + len(vals)
    if not cmds or not replies:
        return None
    addrs = sorted({m.group(1).decode() for m in cmds})
    conf = "high" if (ids or (meas and vals)) and len(cmds) >= 2 else "medium"
    return {
        "protocol": "SDI-12",
        "frames": len(cmds) + replies,
        "commands": len(cmds),
        "replies": replies,
        "addresses": addrs,
        "confidence": conf,
        "examples": [{"offset": m.start(), "command": m.group(0).decode()} for m in cmds[:_MAX_EXAMPLES]],
        "line": "1200 baud 7E1, break before each command",
    }


def _lin(data: bytes) -> dict[str, Any] | None:
    frames = [f for f in lin.find_frames(data) if f.get("checksum_model")]
    if not frames:
        return None
    ids = sorted({f["id"] for f in frames})
    return {
        "protocol": "LIN",
        "frames": len(frames),
        "ids": ids,
        "confidence": "high" if len(frames) >= 2 else "medium",
        "examples": [{k: f[k] for k in ("offset", "id", "data", "checksum_model") if k in f} for f in frames[:_MAX_EXAMPLES]],
        "line": "UART 8N1 (19200/10417/9600), break before each header",
    }


def _dmx(data: bytes) -> dict[str, Any] | None:
    pro = [m for m in dmx512.parse_pro_messages(data) if m["label"] in (6, 3, 5, 8, 10)]
    if pro:
        return {"protocol": "Enttec DMX USB Pro API", "frames": len(pro), "labels": sorted({m["label"] for m in pro}), "confidence": "high" if len(pro) > 1 or pro[0]["label"] == 6 else "medium", "examples": [{"offset": m["offset"], "label": m["label"], "length": m["length"]} for m in pro[:_MAX_EXAMPLES]]}
    # Raw DMX at 250 kbaud: each packet is break (read as 0x00) + start code 0x00 + slots.
    # Look for b"\x00\x00" packet starts at a constant spacing of >= 25 bytes.
    if len(data) < 120:
        return None
    from ..analysis import find_modbus_rtu_frames  # periodic Modbus polling has the same shape

    rtu = find_modbus_rtu_frames(data)
    if rtu and sum(len(f) for _, f in rtu) > 0.3 * len(data):
        return None
    starts = [m.start() for m in re.finditer(rb"(?<!\x00)\x00\x00", data)]
    if len(starts) < 3:
        return None
    gaps = [b - a for a, b in zip(starts, starts[1:])]
    common = max(set(gaps), key=gaps.count)
    n = gaps.count(common)
    if common >= 26 and n >= 3 and n >= 0.6 * len(gaps):
        return {"protocol": "DMX512 (raw, break read as 0x00)", "frames": n + 1, "slots_per_packet": common - 2, "confidence": "low", "note": "packets of constant length starting with 0x00 0x00; check: 250000 baud 8N2"}
    return None


def _telnet(data: bytes) -> dict[str, Any] | None:
    seq = re.findall(rb"\xff[\xfb-\xfe][\x00-\x2c]", data)
    known = [q for q in seq if q[2] in telnet.OPTIONS and q[2] != 0]
    if len(known) < 2:
        return None
    s = telnet.TelnetSession()
    s.feed(data)
    return {"protocol": "Telnet negotiation", "frames": len(seq), "confidence": "high" if len(seq) >= 3 else "medium", "examples": [{"negotiation": s.log[:6]}], "note": "use telnet_transact to answer and strip it"}


def recognize(data: bytes) -> list[dict[str, Any]]:
    """Detect HART, M-Bus, IEC 62056-21, SDI-12, LIN, DMX512 and Telnet in `data`."""
    if not data:
        return []
    out = []
    for det in (_hart, _mbus, _iec, _sdi12, _lin, _dmx, _telnet):
        r = det(data)
        if r:
            out.append(r)
    return out
