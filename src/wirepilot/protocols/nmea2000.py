"""NMEA 2000 (IEC 61162-3) on CAN: 250 kbit/s, 29-bit identifiers with the J1939 layout.

PGNs above 0xFFFF use the data page bit (DP=1), e.g. 127250 = 0x1F112. Messages longer than 8
bytes use the NMEA 2000 fast-packet protocol (up to 223 bytes):
  frame 0: byte0 = sequence counter (bits 7-5) | frame counter 0 (bits 4-0), byte1 = total
           length, bytes 2-7 = first 6 data bytes
  frame n: byte0 = sequence counter | n, bytes 1-7 = next 7 data bytes
ISO 11783 transport (TP.CM/TP.DT, as J1939) is used for a few PGNs; j1939.TpReassembler handles it.

Field layouts are from the canboat project's PGN database (github.com/canboat/canboat,
pgns.json), which documents the publicly known NMEA 2000 PGNs. Resolutions: angles 0.0001 rad,
temperatures 0.01 K, speeds 0.01 m/s, unless noted. "Not available" is the all-ones value
(0x7F.. for signed fields); such fields are returned as None.
"""

from __future__ import annotations

import math
import time
from typing import TYPE_CHECKING, Any, Callable

from . import ProtocolError
from . import j1939

if TYPE_CHECKING:
    from ..connection import Connection

# Fast-packet PGNs among the commonly seen ones (canboat "Type": "Fast").
FAST_PACKET = {
    126208, 126464, 126720, 126983, 126984, 126985, 126986, 126987, 126988, 126996, 126998,
    127233, 127237, 127489, 127490, 127491, 127494, 127495, 127496, 127497, 127498, 127503,
    127504, 127506, 127507, 127509, 127510, 127511, 127512, 127513, 127514, 128275, 128520,
    129029, 129038, 129039, 129040, 129041, 129044, 129045, 129284, 129285, 129301, 129302,
    129538, 129540, 129541, 129542, 129545, 129547, 129549, 129551, 129556, 129792, 129793,
    129794, 129795, 129796, 129797, 129798, 129799, 129800, 129801, 129802, 129803, 129804,
    129805, 129806, 129807, 129808, 129809, 129810, 130052, 130053, 130054, 130060, 130061,
    130064, 130065, 130066, 130067, 130068, 130069, 130070, 130071, 130072, 130073, 130074,
    130320, 130321, 130322, 130323, 130324, 130567, 130577, 130578, 130816,
}

PGN_NAMES = {
    59392: "ISO acknowledgement",
    59904: "ISO request",
    60160: "ISO transport protocol data transfer",
    60416: "ISO transport protocol connection management",
    60928: "ISO address claim",
    65240: "ISO commanded address",
    126208: "NMEA request/command/acknowledge group function",
    126464: "PGN list (transmit/receive)",
    126992: "system time",
    126993: "heartbeat",
    126996: "product information",
    126998: "configuration information",
    127245: "rudder",
    127250: "vessel heading",
    127251: "rate of turn",
    127257: "attitude",
    127258: "magnetic variation",
    127488: "engine parameters, rapid update",
    127489: "engine parameters, dynamic",
    127493: "transmission parameters, dynamic",
    127505: "fluid level",
    127508: "battery status",
    128259: "speed (water referenced)",
    128267: "water depth",
    128275: "distance log",
    129025: "position, rapid update",
    129026: "COG and SOG, rapid update",
    129029: "GNSS position data",
    129033: "time and date",
    129539: "GNSS DOPs",
    129540: "GNSS satellites in view",
    130306: "wind data",
    130310: "environmental parameters (water/air temperature, pressure)",
    130311: "environmental parameters",
    130312: "temperature",
    130313: "humidity",
    130314: "actual pressure",
    130316: "temperature, extended range",
}

# NMEA 2000 manufacturer codes (subset, from canboat's manufacturer list).
MANUFACTURERS = {
    135: "Airmar",
    137: "Maretron",
    140: "Lowrance",
    144: "Mercury Marine",
    229: "Garmin",
    275: "Navico",
    358: "Victron Energy",
    381: "B&G",
    1851: "Raymarine",
    1855: "Furuno",
    1857: "Simrad",
}

TEMP_SOURCES = {0: "sea", 1: "outside", 2: "inside", 3: "engine room", 4: "main cabin", 5: "live well", 6: "bait well", 7: "refrigeration", 8: "heating system", 9: "dew point", 10: "apparent wind chill", 11: "theoretical wind chill", 12: "heat index", 13: "freezer", 14: "exhaust gas", 15: "shaft seal"}
WIND_REF = {0: "true (ground referenced to north)", 1: "magnetic (ground referenced to magnetic north)", 2: "apparent", 3: "true (boat referenced)", 4: "true (water referenced)"}
DIRECTION_REF = {0: "true", 1: "magnetic", 2: "error", 3: "null"}


class Nmea2000Error(ProtocolError):
    pass


# ---------------------------------------------------------------------- field helpers
def _uint(d: bytes, off: int, n: int) -> int | None:
    if off + n > len(d):
        return None
    v = int.from_bytes(d[off : off + n], "little")
    return None if v == (1 << (8 * n)) - 1 else v


def _int(d: bytes, off: int, n: int) -> int | None:
    if off + n > len(d):
        return None
    v = int.from_bytes(d[off : off + n], "little", signed=True)
    return None if v == (1 << (8 * n - 1)) - 1 else v


def _scaled(v: int | None, scale: float, offset: float = 0.0, nd: int = 4) -> float | None:
    return None if v is None else round(v * scale + offset, nd)


def _deg(v: int | None) -> float | None:
    return None if v is None else round(math.degrees(v * 0.0001), 2)


def _kelvin_to_c(v: int | None, scale: float = 0.01) -> float | None:
    return None if v is None else round(v * scale - 273.15, 2)


def _bits(d: bytes, off: int, shift: int, n: int) -> int | None:
    if off >= len(d):
        return None
    return (d[off] >> shift) & ((1 << n) - 1)


# ---------------------------------------------------------------------- decoders
def _heading(d: bytes) -> dict[str, Any]:
    ref = _bits(d, 7, 0, 2)
    return {"sid": d[0], "heading_deg": _deg(_uint(d, 1, 2)), "deviation_deg": _deg(_int(d, 3, 2)), "variation_deg": _deg(_int(d, 5, 2)), "reference": DIRECTION_REF.get(ref, ref)}


def _attitude(d: bytes) -> dict[str, Any]:
    return {"sid": d[0], "yaw_deg": _deg(_int(d, 1, 2)), "pitch_deg": _deg(_int(d, 3, 2)), "roll_deg": _deg(_int(d, 5, 2))}


def _speed(d: bytes) -> dict[str, Any]:
    return {"sid": d[0], "speed_water_mps": _scaled(_uint(d, 1, 2), 0.01), "speed_ground_mps": _scaled(_uint(d, 3, 2), 0.01), "water_ref_type": _uint(d, 5, 1)}


def _depth(d: bytes) -> dict[str, Any]:
    return {"sid": d[0], "depth_m": _scaled(_uint(d, 1, 4), 0.01), "offset_m": _scaled(_int(d, 5, 2), 0.001), "range_m": _scaled(_uint(d, 7, 1), 10)}


def _position(d: bytes) -> dict[str, Any]:
    return {"latitude": _scaled(_int(d, 0, 4), 1e-7, nd=7), "longitude": _scaled(_int(d, 4, 4), 1e-7, nd=7)}


def _cog_sog(d: bytes) -> dict[str, Any]:
    ref = _bits(d, 1, 0, 2)
    sog = _scaled(_uint(d, 4, 2), 0.01)
    return {"sid": d[0], "cog_reference": DIRECTION_REF.get(ref, ref), "cog_deg": _deg(_uint(d, 2, 2)), "sog_mps": sog, "sog_knots": None if sog is None else round(sog * 3600 / 1852, 2)}


def _wind(d: bytes) -> dict[str, Any]:
    ref = _bits(d, 5, 0, 3)
    spd = _scaled(_uint(d, 1, 2), 0.01)
    return {"sid": d[0], "speed_mps": spd, "speed_knots": None if spd is None else round(spd * 3600 / 1852, 2), "angle_deg": _deg(_uint(d, 3, 2)), "reference": WIND_REF.get(ref, ref)}


def _engine_rapid(d: bytes) -> dict[str, Any]:
    tt = _int(d, 5, 1)
    return {"instance": d[0], "speed_rpm": _scaled(_uint(d, 1, 2), 0.25), "boost_pressure_kpa": _scaled(_uint(d, 3, 2), 0.1), "tilt_trim_pct": tt}


def _engine_dynamic(d: bytes) -> dict[str, Any]:
    return {
        "instance": d[0],
        "oil_pressure_kpa": _scaled(_uint(d, 1, 2), 0.1),
        "oil_temperature_c": _kelvin_to_c(_uint(d, 3, 2), 0.1),
        "coolant_temperature_c": _kelvin_to_c(_uint(d, 5, 2), 0.01),
        "alternator_v": _scaled(_int(d, 7, 2), 0.01),
        "fuel_rate_lph": _scaled(_int(d, 9, 2), 0.1),
        "engine_hours": _scaled(_uint(d, 11, 4), 1 / 3600, nd=2),
        "coolant_pressure_kpa": _scaled(_uint(d, 15, 2), 0.1),
        "fuel_pressure_kpa": _scaled(_uint(d, 17, 2), 1.0),
        "discrete_status1": _uint(d, 20, 2),
        "discrete_status2": _uint(d, 22, 2),
        "load_pct": _int(d, 24, 1),
        "torque_pct": _int(d, 25, 1),
    }


def _battery(d: bytes) -> dict[str, Any]:
    return {"instance": d[0], "voltage_v": _scaled(_int(d, 1, 2), 0.01), "current_a": _scaled(_int(d, 3, 2), 0.1), "temperature_c": _kelvin_to_c(_uint(d, 5, 2)), "sid": _uint(d, 7, 1)}


def _temperature(d: bytes) -> dict[str, Any]:
    src = d[2] if len(d) > 2 else None
    return {"sid": d[0], "instance": d[1], "source": TEMP_SOURCES.get(src, src), "actual_c": _kelvin_to_c(_uint(d, 3, 2)), "set_c": _kelvin_to_c(_uint(d, 5, 2))}


def _env_130310(d: bytes) -> dict[str, Any]:
    return {"sid": d[0], "water_temperature_c": _kelvin_to_c(_uint(d, 1, 2)), "outside_temperature_c": _kelvin_to_c(_uint(d, 3, 2)), "pressure_hpa": _uint(d, 5, 2)}


def _rate_of_turn(d: bytes) -> dict[str, Any]:
    v = _int(d, 1, 4)
    return {"sid": d[0], "rate_deg_per_min": None if v is None else round(math.degrees(v * 3.125e-8) * 60, 3)}


def _product_info(d: bytes) -> dict[str, Any]:
    def s(off: int) -> str:
        return d[off : off + 32].decode("latin-1").rstrip("\x00\xff @").strip()

    return {
        "nmea2000_version": _scaled(_uint(d, 0, 2), 0.001, nd=3),
        "product_code": _uint(d, 2, 2),
        "model_id": s(4),
        "software_version": s(36),
        "model_version": s(68),
        "serial": s(100),
        "certification_level": _uint(d, 132, 1),
        "load_equivalency": _uint(d, 133, 1),
    }


def _system_time(d: bytes) -> dict[str, Any]:
    days = _uint(d, 2, 2)
    secs = _uint(d, 4, 4)
    out: dict[str, Any] = {"sid": d[0], "source": _bits(d, 1, 0, 4), "days_since_1970": days, "seconds_since_midnight": _scaled(secs, 0.0001)}
    if days is not None and secs is not None:
        out["utc"] = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(days * 86400 + secs * 0.0001))
    return out


def _address_claim(d: bytes) -> dict[str, Any]:
    n = j1939.decode_name(d)
    out = {
        "unique_number": n["identity_number"],
        "manufacturer_code": n["manufacturer_code"],
        "manufacturer": MANUFACTURERS.get(n["manufacturer_code"], ""),
        "device_instance_lower": n["ecu_instance"],
        "device_instance_upper": n["function_instance"],
        "device_function": n["function"],
        "device_class": n["vehicle_system"],
        "system_instance": n["vehicle_system_instance"],
        "industry_group": n["industry_group"],
        "industry_group_name": n["industry_group_name"],
        "arbitrary_address_capable": n["arbitrary_address_capable"],
    }
    return out


DECODERS: dict[int, Callable[[bytes], dict[str, Any]]] = {
    60928: _address_claim,
    126992: _system_time,
    126996: _product_info,
    127250: _heading,
    127251: _rate_of_turn,
    127257: _attitude,
    127488: _engine_rapid,
    127489: _engine_dynamic,
    127508: _battery,
    128259: _speed,
    128267: _depth,
    129025: _position,
    129026: _cog_sog,
    130306: _wind,
    130310: _env_130310,
    130312: _temperature,
}


def decode(pgn: int, data: bytes) -> dict[str, Any]:
    """Decode one complete NMEA 2000 message payload (already reassembled)."""
    out: dict[str, Any] = {"pgn": pgn, "name": PGN_NAMES.get(pgn, "")}
    fn = DECODERS.get(pgn)
    if fn is None:
        out["raw"] = data.hex(" ")
        return out
    if not data:
        out["error"] = "empty payload"
        return out
    try:
        out["fields"] = fn(data)
    except Exception as e:  # truncated or odd payloads
        out["error"] = f"cannot decode: {e!r}"
        out["raw"] = data.hex(" ")
    return out


# ---------------------------------------------------------------------- fast packet
class FastPacketReassembler:
    """feed(can_id, data) returns (pgn, source, payload) when a message is complete. Single-frame
    PGNs are returned at once. Keyed by (source, pgn, sequence counter) as canboat does."""

    def __init__(self, timeout: float = 0.75):
        self.timeout = timeout
        self.partial: dict[tuple[int, int, int], dict[str, Any]] = {}
        self.dropped = 0

    def feed(self, can_id: int, data: bytes) -> tuple[int, int, bytes] | None:
        info = j1939.parse_id(can_id)
        pgn, sa = info["pgn"], info["source"]
        if pgn not in FAST_PACKET:
            return pgn, sa, bytes(data)
        if not data:
            return None
        now = time.monotonic()
        for k in [k for k, v in self.partial.items() if now - v["t"] > self.timeout]:
            del self.partial[k]
            self.dropped += 1
        seq, frame = data[0] >> 5, data[0] & 0x1F
        key = (sa, pgn, seq)
        if frame == 0:
            if len(data) < 2:
                return None
            total = data[1]
            buf = bytearray(data[2:8])
            if len(buf) >= total:
                return pgn, sa, bytes(buf[:total])
            self.partial[key] = {"total": total, "buf": buf, "next": 1, "t": now}
            return None
        p = self.partial.get(key)
        if p is None:
            return None
        if frame != p["next"]:
            del self.partial[key]
            self.dropped += 1
            return None
        p["buf"].extend(data[1:8])
        p["next"] += 1
        p["t"] = now
        if len(p["buf"]) >= p["total"]:
            del self.partial[key]
            return pgn, sa, bytes(p["buf"][: p["total"]])
        return None


def fast_packet_frames(payload: bytes, seq: int = 0) -> list[bytes]:
    """Split a payload into fast-packet frames (each padded to 8 bytes with 0xFF)."""
    frames = [bytes([(seq & 7) << 5, len(payload)]) + payload[:6]]
    pos, n = 6, 1
    while pos < len(payload):
        frames.append(bytes([(seq & 7) << 5 | n]) + payload[pos : pos + 7])
        pos += 7
        n += 1
    return [f.ljust(8, b"\xff") for f in frames]


# ---------------------------------------------------------------------- live
def listen(conn: "Connection", seconds: float = 5.0) -> dict[str, Any]:
    """Passive summary of an NMEA 2000 bus: devices by source address (with address claim and
    product information when seen), PGNs with counts/rates and the latest decoded values."""
    fp = FastPacketReassembler()
    tp = j1939.TpReassembler()
    t0 = time.monotonic()
    deadline = t0 + seconds
    devices: dict[int, dict[str, Any]] = {}
    frames = 0
    while time.monotonic() < deadline:
        for f in conn.read_frames(max_frames=200, timeout=min(0.1, max(deadline - time.monotonic(), 0.001))):
            if not f.meta.get("extended"):
                continue
            frames += 1
            cid = f.meta["can_id"]
            done = None
            m = tp.feed(cid, f.data)
            if m is not None:
                done = (m["pgn"], m["source"], m["data"])
            else:
                info = j1939.parse_id(cid)
                if info["pgn"] in (j1939.PGN_TP_CM, j1939.PGN_TP_DT):
                    continue
                done = fp.feed(cid, f.data)
            if done is None:
                continue
            pgn, sa, payload = done
            dev = devices.setdefault(sa, {"source": sa, "pgns": {}})
            entry = dev["pgns"].setdefault(pgn, {"pgn": pgn, "name": PGN_NAMES.get(pgn, ""), "count": 0})
            entry["count"] += 1
            dec = decode(pgn, payload)
            if "fields" in dec:
                entry["latest"] = dec["fields"]
            else:
                entry["last_raw"] = payload.hex(" ")[:96]
            if pgn == 60928 and "fields" in dec:
                dev["claim"] = dec["fields"]
            if pgn == 126996 and "fields" in dec:
                dev["product"] = dec["fields"]
    span = max(time.monotonic() - t0, 1e-6)
    out_devs = []
    for sa, dev in sorted(devices.items()):
        pg = sorted(dev["pgns"].values(), key=lambda e: e["pgn"])
        for e in pg:
            e["rate_hz"] = round(e["count"] / span, 2)
        dev["pgns"] = pg
        out_devs.append(dev)
    out: dict[str, Any] = {"seconds": round(span, 2), "frames": frames, "devices": out_devs}
    if fp.dropped:
        out["fast_packets_dropped"] = fp.dropped
    if not frames:
        out["hint"] = "No 29-bit frames. NMEA 2000 is 250 kbit/s. Check the backbone has 12 V on the power pair (NET-S/NET-C), both 120 ohm terminators, and the adapter is on the data pair (NET-H/NET-L)."
    return out


def request(conn: "Connection", pgn: int, destination: int = 0xFF, source: int = 0xFE, timeout: float = 1.5) -> list[dict[str, Any]]:
    """ISO request (59904) for a PGN; collects and decodes single, fast-packet and TP answers.
    Source defaults to the null address 254 (allowed for requests without claiming)."""
    conn.flush_input()
    fp = FastPacketReassembler()
    tp = j1939.TpReassembler()
    conn.write(pgn.to_bytes(3, "little"), can_id=j1939.make_id(j1939.PGN_REQUEST, source, destination, 6), extended=True)
    out = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for f in conn.read_frames(max_frames=200, timeout=min(0.1, max(deadline - time.monotonic(), 0.001))):
            if not f.meta.get("extended"):
                continue
            cid = f.meta["can_id"]
            m = tp.feed(cid, f.data)
            done = (m["pgn"], m["source"], m["data"]) if m else None
            if done is None and j1939.parse_id(cid)["pgn"] not in (j1939.PGN_TP_CM, j1939.PGN_TP_DT):
                done = fp.feed(cid, f.data)
            if done and done[0] == pgn:
                out.append({"source": done[1], **decode(pgn, done[2])})
    return out
