"""BACnet MS/TP (ASHRAE 135 clause 9) frame decoder for sniffing an RS-485 trunk.

Frame: 55 FF type dest src len_hi len_lo header_crc [data(len) data_crc_lo data_crc_hi] [FF pad]
  header CRC: CRC-8 x^8+x^7+1 over type..len_lo, init 0xFF, sent as ones' complement
              (Annex G.1). Check: running CRC over the 5 bytes plus the CRC byte = 0x55.
  data CRC:   CRC-16 CCITT reflected, init 0xFFFF, sent ones' complement low byte first
              (Annex G.2) = CRC-16/X-25. Check: running CRC over data + CRC = 0xF0B8.
Data frames (types 5, 6) carry an NPDU + APDU, decoded with protocols.bacnet.
Types 32+ (2016 extended frames) are COBS-encoded; they are listed but not decoded.

Usual speeds: 9600, 19200, 38400, 76800 (also 57600, 115200), 8N1.
Acting as an MS/TP master on the token ring is not implemented: this module only listens.
"""

from __future__ import annotations

import time
from collections import Counter
from typing import TYPE_CHECKING, Any

from . import ProtocolError, bacnet

if TYPE_CHECKING:
    from ..connection import Connection

FRAME_TYPES = {
    0: "Token",
    1: "Poll For Master",
    2: "Reply To Poll For Master",
    3: "Test Request",
    4: "Test Response",
    5: "BACnet Data Expecting Reply",
    6: "BACnet Data Not Expecting Reply",
    7: "Reply Postponed",
    32: "BACnet Extended Data Expecting Reply (COBS)",
    33: "BACnet Extended Data Not Expecting Reply (COBS)",
    34: "IPv6 over MS/TP Encapsulation (COBS)",
}
BROADCAST = 255
COMMON_BAUDS = [38400, 76800, 9600, 19200, 57600, 115200]


class MstpError(ProtocolError):
    pass


def _hcrc(b: int, crc: int) -> int:
    crc ^= b
    crc = crc ^ (crc << 1) ^ (crc << 2) ^ (crc << 3) ^ (crc << 4) ^ (crc << 5) ^ (crc << 6) ^ (crc << 7)
    return ((crc & 0xFE) ^ ((crc >> 8) & 1)) & 0xFF


def header_crc(header5: bytes) -> int:
    """Value to transmit (ones' complement) for type, dest, src, len_hi, len_lo."""
    crc = 0xFF
    for b in header5:
        crc = _hcrc(b, crc)
    return (~crc) & 0xFF


def _dcrc(b: int, crc: int) -> int:
    crc_low = (crc & 0xFF) ^ b
    crc_low ^= (crc_low << 4) & 0xFF
    return ((crc >> 8) ^ (crc_low << 8) ^ (crc_low << 3) ^ (crc_low >> 4)) & 0xFFFF


def data_crc(data: bytes) -> int:
    """Value to transmit (ones' complement, sent low byte first)."""
    crc = 0xFFFF
    for b in data:
        crc = _dcrc(b, crc)
    return (~crc) & 0xFFFF


def build_frame(frame_type: int, dest: int, src: int, data: bytes = b"") -> bytes:
    hdr = bytes([frame_type, dest, src, len(data) >> 8, len(data) & 0xFF])
    out = b"\x55\xff" + hdr + bytes([header_crc(hdr)])
    if data:
        c = data_crc(data)
        out += data + bytes([c & 0xFF, c >> 8])
    return out


def parse_frame(buf: bytes) -> dict[str, Any]:
    """Decode one frame at the start of buf. Raises MstpError if the header is not valid."""
    if len(buf) < 8 or buf[0] != 0x55 or buf[1] != 0xFF:
        raise MstpError("MS/TP frame must start with 55 FF and have an 8-byte header")
    hdr = buf[2:7]
    if header_crc(hdr) != buf[7]:
        raise MstpError(f"bad header CRC in {buf[:8].hex(' ')}")
    ftype, dest, src = hdr[0], hdr[1], hdr[2]
    ln = hdr[3] << 8 | hdr[4]
    out: dict[str, Any] = {
        "type": FRAME_TYPES.get(ftype, "proprietary" if ftype >= 128 else f"type {ftype}"),
        "type_id": ftype,
        "dest": "broadcast" if dest == BROADCAST else dest,
        "src": src,
        "length": ln,
        "frame_len": 8 + (ln + 2 if ln else 0),
    }
    if ln:
        if len(buf) < 8 + ln + 2:
            raise MstpError("frame truncated")
        data = buf[8 : 8 + ln]
        c = data_crc(data)
        if buf[8 + ln] != (c & 0xFF) or buf[9 + ln] != (c >> 8):
            out["data_crc_error"] = True
        out["data"] = data.hex(" ")
        if ftype in (5, 6) and not out.get("data_crc_error"):
            try:
                out["bacnet"] = bacnet.parse_npdu_apdu(data)
            except (ProtocolError, IndexError, ValueError) as e:
                out["bacnet_error"] = str(e)
    return out


def find_frames(data: bytes) -> tuple[list[tuple[int, dict[str, Any]]], dict[str, int]]:
    """Scan a byte stream for MS/TP frames with a valid header CRC."""
    frames: list[tuple[int, dict[str, Any]]] = []
    stats = {"header_crc_errors": 0, "data_crc_errors": 0, "truncated": 0}
    i = 0
    n = len(data)
    while i <= n - 8:
        j = data.find(b"\x55\xff", i)
        if j < 0 or j > n - 8:
            break
        try:
            f = parse_frame(data[j:])
        except MstpError as e:
            if "truncated" in str(e):
                stats["truncated"] += 1
                break
            stats["header_crc_errors"] += 1
            i = j + 1
            continue
        if f.get("data_crc_error"):
            stats["data_crc_errors"] += 1
        frames.append((j, f))
        i = j + f["frame_len"]
    return frames, stats


def summarize(frames: list[dict[str, Any]], stats: dict[str, int] | None = None, seconds: float | None = None) -> dict[str, Any]:
    """Who is on the trunk: masters passing the token, stations answering Poll For Master,
    data traffic, errors, and hints."""
    types = Counter(f["type"] for f in frames)
    token_holders = Counter(f["src"] for f in frames if f["type_id"] == 0)
    token_pairs = Counter((f["src"], f["dest"]) for f in frames if f["type_id"] == 0)
    pfm_targets = sorted({f["dest"] for f in frames if f["type_id"] == 1 and isinstance(f["dest"], int)})
    pfm_senders = sorted({f["src"] for f in frames if f["type_id"] == 1})
    replied = sorted({f["src"] for f in frames if f["type_id"] == 2})
    data_src = Counter(f["src"] for f in frames if f["type_id"] in (5, 6, 7, 32, 33))
    masters = sorted(set(token_holders) | set(pfm_senders) | set(replied))
    slaves = sorted(set(data_src) - set(masters))
    services = Counter()
    devices: dict[int, dict[str, Any]] = {}
    for f in frames:
        a = f.get("bacnet", {}).get("apdu", {})
        if a:
            services[a.get("service", a.get("type"))] += 1
        if a.get("service") == "i-Am":
            devices[f["src"]] = {"mac": f["src"], "device_instance": a.get("device_instance"), "vendor_id": a.get("vendor_id")}
    out: dict[str, Any] = {
        "frames": len(frames),
        "frame_types": dict(types),
        "masters": masters,
        "token_passing": [{"from": a, "to": b, "count": c} for (a, b), c in sorted(token_pairs.items())],
        "poll_for_master_sent_to": pfm_targets[:40],
        "answered_poll_for_master": replied,
        "slaves_or_data_only_nodes": slaves,
        "data_frames_by_source": dict(sorted(data_src.items())),
        "bacnet_services": dict(services),
        "devices_from_i_am": list(devices.values()),
    }
    if seconds:
        out["seconds"] = round(seconds, 2)
        if token_holders:
            out["token_rotations_per_s"] = round(sum(token_holders.values()) / max(len(token_holders), 1) / seconds, 2)
    if stats:
        out.update(stats)
    hints = []
    if not frames:
        hints.append("No MS/TP frames found: wrong baud (try 38400 and 76800 first, then 9600/19200/57600/115200), A/B swapped, or no master on the trunk (MS/TP is silent without a master).")
    else:
        if stats and stats.get("header_crc_errors", 0) > len(frames) / 10:
            hints.append("Many header CRC errors: noise, missing termination/bias, or a node at a different baud rate.")
        if pfm_targets and masters:
            mx = max(masters)
            hints.append(f"Highest master MAC seen is {mx}; Poll For Master goes up to {max(pfm_targets)} (Max_Master). Setting Max_Master just above the highest MAC speeds up the ring.")
        if len(token_holders) == 1 and not replied:
            hints.append("Only one master holds the token and nobody answers Poll For Master: the other devices are slaves, at another baud, or have duplicate/out-of-range MAC addresses.")
    out["hints"] = hints
    return out


def listen(conn: "Connection", seconds: float = 5.0) -> dict[str, Any]:
    """Collect bytes from a serial Connection for `seconds` and analyse the MS/TP traffic."""
    t0 = time.monotonic()
    buf = bytearray()
    deadline = t0 + seconds
    while time.monotonic() < deadline:
        buf += conn.read(timeout=min(0.2, max(deadline - time.monotonic(), 0.001)), idle=None)
    frames, stats = find_frames(bytes(buf))
    out = summarize([f for _, f in frames], stats, time.monotonic() - t0)
    out["bytes"] = len(buf)
    out["examples"] = [f for _, f in frames if f["type_id"] in (5, 6)][:5]
    return out
