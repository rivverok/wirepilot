"""Recognisers for utility / building automation framing in a captured byte stream:
DNP3 link frames, IEC 60870-5-104 APDUs, IEC 60870-5-101/103 FT1.2 frames and BACnet MS/TP
frames. Meant to be called from analysis.analyze_bytes:

    from .protocols.recognize_scada import recognize
    detected += recognize(data)

Each entry has the same shape as the other "detected" items of analysis.py:
{"protocol", "frames", "coverage", "examples": [{"offset", "hex", "meaning"}], ...}.
Only the last `limit_bytes` of the stream are searched. Checks used: DNP3 header and block
CRC-16; FT1.2 checksum + end byte 16; MS/TP header CRC-8 (data CRC counted separately);
IEC 104 has no checksum, so it is reported only when its frames chain back to back with
valid control fields and known type ids.
"""

from __future__ import annotations

from typing import Any

from . import dnp3, iec101, iec104, mstp


def _dnp3(data: bytes) -> dict[str, Any] | None:
    found = []
    i = 0
    while True:
        j = data.find(b"\x05\x64", i)
        if j < 0 or len(data) - j < 10:
            break
        if dnp3._crc_bytes(data[j : j + 8]) == data[j + 8 : j + 10] and data[j + 2] >= 5:
            total = dnp3.link_frame_length(data[j + 2])
            try:
                lf = dnp3.parse_link_frame(data[j : j + total])
            except dnp3.Dnp3Error:
                i = j + 2
                continue
            found.append((j, lf))
            i = j + total
        else:
            i = j + 1
    if not found:
        return None
    examples = []
    for off, lf in found[:5]:
        d = lf.describe()
        meaning = f"{d['src']} -> {d['dest']} {d['function']} ({d['dir']})"
        if lf.prm and lf.func in (3, 4) and len(lf.user) >= 3:
            fc = lf.user[2]
            meaning += f", app {dnp3.FUNCTIONS.get(fc, fc)}" if lf.user[0] & dnp3.TP_FIR else ", continuation segment"
        examples.append({"offset": off, "hex": lf.raw[:48].hex(" "), "meaning": meaning})
    masters = sorted({lf.src for _, lf in found if lf.dir})
    outstations = sorted({lf.src for _, lf in found if not lf.dir})
    return {
        "protocol": "DNP3",
        "frames": len(found),
        "coverage": round(sum(len(lf.raw) for _, lf in found) / len(data), 3),
        "masters": masters,
        "outstations": outstations,
        "examples": examples,
        "tools": ["dnp3_decode", "dnp3_integrity_poll"],
    }


def _ft12_at(data: bytes, i: int) -> int:
    """Length of a valid FT1.2 frame at i (1-byte link address for fixed frames), else 0."""
    b = data[i]
    if b == 0x68 and i + 6 <= len(data) and data[i + 1] == data[i + 2] and data[i + 3] == 0x68 and data[i + 1] >= 2:
        ln = data[i + 1]
        end = i + 4 + ln
        if end + 2 <= len(data) and data[end + 1] == 0x16 and iec101.checksum(data[i + 4 : end]) == data[end]:
            return ln + 6
    if b == 0x10 and i + 5 <= len(data) and data[i + 4] == 0x16 and (data[i + 1] + data[i + 2]) & 0xFF == data[i + 3]:
        return 5
    return 0


def _iec101(data: bytes) -> dict[str, Any] | None:
    found = []
    i = 0
    while i < len(data):
        n = _ft12_at(data, i) if data[i] in (0x10, 0x68) else 0
        if n:
            found.append((i, data[i : i + n]))
            i += n
        else:
            i += 1
    if not found:
        return None
    variable = [f for f in found if f[1][0] == 0x68]
    fixed = [f for f in found if f[1][0] == 0x10]
    if not variable and len(fixed) < 2:
        return None
    examples = []
    for off, f in found[:5]:
        try:
            p = iec101.parse_frame(f, 1)
            meaning = p.get("function", "single character ACK")
            meaning = f"link address {p['address']}: {meaning}" if "address" in p else meaning
            if p.get("asdu"):
                a = p["asdu"]
                name = iec104.TYPES.get(a[0], (f"type {a[0]}",))[0]
                meaning += f", ASDU {name} cause {a[2] & 0x3F}"
        except iec101.Iec101Error as e:
            meaning = str(e)
        examples.append({"offset": off, "hex": f[:48].hex(" "), "meaning": meaning})
    return {
        "protocol": "IEC 60870-5-101/103 (FT1.2)",
        "frames": len(found),
        "variable_frames": len(variable),
        "fixed_frames": len(fixed),
        "coverage": round(sum(len(f) for _, f in found) / len(data), 3),
        "examples": examples,
        "note": "fixed frames assumed to have a 1-byte link address; 101 and 103 share this framing (the ASDU type ids tell them apart)",
        "tools": ["iec101_decode"],
    }


def _iec104_at(data: bytes, i: int) -> int:
    if i + 6 > len(data) or data[i] != 0x68:
        return 0
    ln = data[i + 1]
    if ln < 4 or ln > 253 or i + 2 + ln > len(data):
        return 0
    c1, c2, c3, c4 = data[i + 2 : i + 6]
    if c1 & 1 == 0:  # I
        if c3 & 1 or ln < 10:
            return 0
        tid, cot = data[i + 6], data[i + 8] & 0x3F
        if tid not in iec104.TYPES or cot not in iec104.COT or (data[i + 7] & 0x7F) == 0:
            return 0
        return ln + 2
    if c1 == 0x01:  # S
        return 6 if ln == 4 and c2 == 0 and not c3 & 1 else 0
    if c1 in iec104.U_FUNCS:  # U
        return 6 if ln == 4 and c2 == c3 == c4 == 0 else 0
    return 0


def _iec104(data: bytes) -> dict[str, Any] | None:
    found = []
    i = 0
    while i < len(data):
        if data[i] == 0x68 and not _ft12_at(data, i):
            n = _iec104_at(data, i)
            if n:
                found.append((i, data[i : i + n]))
                i += n
                continue
        i += 1
    if not found:
        return None
    # without a checksum, demand chained frames (or one frame that is the whole block)
    chained = sum(1 for (a, fa), (b, _) in zip(found, found[1:]) if a + len(fa) == b)
    if len(found) < 2 and len(found[0][1]) != len(data):
        return None
    if len(found) >= 2 and chained == 0:
        return None
    examples = []
    for off, f in found[:5]:
        p = iec104.parse_apdu(f)
        if p["format"] == "I":
            a = p.get("asdu", {})
            meaning = f"I N(S)={p['ns']} N(R)={p['nr']} {a.get('type', '?')} cause {a.get('cause', '?')} CA {a.get('common_address', '?')}"
        elif p["format"] == "S":
            meaning = f"S N(R)={p['nr']}"
        else:
            meaning = f"U {p['function']}"
        examples.append({"offset": off, "hex": f[:48].hex(" "), "meaning": meaning})
    return {
        "protocol": "IEC 60870-5-104",
        "frames": len(found),
        "coverage": round(sum(len(f) for _, f in found) / len(data), 3),
        "examples": examples,
        "tools": ["iec104_decode", "iec104_interrogation"],
    }


def _mstp(data: bytes) -> dict[str, Any] | None:
    frames, stats = mstp.find_frames(data)
    if not frames:
        return None
    good_data = sum(1 for _, f in frames if f.get("length") and not f.get("data_crc_error"))
    if len(frames) < 2 and not good_data:
        return None
    s = mstp.summarize([f for _, f in frames], stats)
    examples = []
    for off, f in frames[:5]:
        meaning = f"{f['type']} {f['src']} -> {f['dest']}"
        a = f.get("bacnet", {}).get("apdu", {})
        if a:
            meaning += f", {a.get('type')} {a.get('service', '')}".rstrip()
        examples.append({"offset": off, "hex": data[off : off + min(f["frame_len"], 48)].hex(" "), "meaning": meaning})
    return {
        "protocol": "BACnet MS/TP",
        "frames": len(frames),
        "coverage": round(sum(f["frame_len"] for _, f in frames) / len(data), 3),
        "masters": s["masters"],
        "header_crc_errors": stats["header_crc_errors"],
        "data_crc_errors": stats["data_crc_errors"],
        "examples": examples,
        "tools": ["mstp_decode", "mstp_listen"],
    }


def recognize(data: bytes, limit_bytes: int = 16384) -> list[dict[str, Any]]:
    """Find DNP3, IEC 104, IEC 101/103 (FT1.2) and BACnet MS/TP framing in `data`.
    Returns a list of detected-protocol dicts (empty when none is found)."""
    if not data:
        return []
    data = bytes(data[-limit_bytes:])
    out = []
    for fn in (_dnp3, _iec104, _iec101, _mstp):
        try:
            r = fn(data)
        except Exception as e:  # a recogniser must never break the analysis
            r = {"protocol": fn.__name__.strip("_"), "recognizer_error": repr(e)}
        if r:
            out.append(r)
    return out
