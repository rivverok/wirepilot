"""OBD-II (SAE J1979 / ISO 15031-5) over ISO-TP on CAN (ISO 15765-4).

CAN addressing (ISO 15765-4):
  11-bit  functional request 0x7DF; physical requests 0x7E0-0x7E7; replies 0x7E8-0x7EF
          (reply id = request id + 8). Bitrate 500 kbit/s (most cars) or 250 kbit/s.
  29-bit  functional request 0x18DB33F1; physical 0x18DA<ecu>F1; replies 0x18DAF1<ecu>.

Services ("modes"): 01 current data, 02 freeze frame, 03 stored DTCs, 04 clear DTCs and
stored values, 07 pending DTCs, 09 vehicle information, 0A permanent DTCs.

PID formulas follow SAE J1979 as published on Wikipedia "OBD-II PIDs" and in python-OBD's
decoders. Values marked `None` are PIDs the ECU reported with an out-of-range code.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Callable

from . import ProtocolError
from . import isotp

if TYPE_CHECKING:
    from ..connection import Connection

FUNCTIONAL_11 = 0x7DF
FUNCTIONAL_29 = 0x18DB33F1
TESTER_29 = 0xF1


class ObdError(ProtocolError):
    pass


# ---------------------------------------------------------------------- PID table
def _u(d: bytes) -> int:
    return int.from_bytes(d, "big")


def _pct(d: bytes) -> float:
    return round(d[0] * 100 / 255, 1)


def _temp(d: bytes) -> int:
    return d[0] - 40


def _trim(d: bytes) -> float:
    return round((d[0] - 128) * 100 / 128, 2)


def _o2(d: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {"voltage_v": round(d[0] / 200, 3)}
    out["short_term_trim_pct"] = None if d[1] == 0xFF else round((d[1] - 128) * 100 / 128, 2)
    return out


def _o2_wide(d: bytes) -> dict[str, Any]:
    return {"lambda": round(_u(d[0:2]) * 2 / 65536, 4), "voltage_v": round(_u(d[2:4]) * 8 / 65536, 3)}


def _o2_wide_current(d: bytes) -> dict[str, Any]:
    return {"lambda": round(_u(d[0:2]) * 2 / 65536, 4), "current_ma": round(_u(d[2:4]) / 256 - 128, 3)}


def _status(d: bytes) -> dict[str, Any]:
    a, b = d[0], d[1]
    out = {"mil_on": bool(a & 0x80), "dtc_count": a & 0x7F, "ignition": "compression" if b & 0x08 else "spark"}
    names = ["misfire", "fuel system", "components"]
    out["continuous_tests"] = {n: {"available": bool(b & (1 << i)), "incomplete": bool(b & (1 << (i + 4)))} for i, n in enumerate(names)}
    spark = ["catalyst", "heated catalyst", "evaporative system", "secondary air", "A/C refrigerant", "oxygen sensor", "oxygen sensor heater", "EGR/VVT"]
    comp = ["NMHC catalyst", "NOx/SCR", "reserved", "boost pressure", "reserved", "exhaust gas sensor", "PM filter", "EGR/VVT"]
    names2 = comp if b & 0x08 else spark
    out["readiness"] = {n: {"available": bool(d[2] & (1 << i)), "incomplete": bool(d[3] & (1 << i))} for i, n in enumerate(names2) if n != "reserved"}
    return out


FUEL_SYSTEM = {0: "off", 1: "open loop (insufficient temperature)", 2: "closed loop", 4: "open loop (engine load or decel cut)", 8: "open loop (system failure)", 16: "closed loop with fault (feedback)"}
OBD_STANDARDS = {1: "OBD-II (CARB)", 2: "OBD (EPA)", 3: "OBD and OBD-II", 4: "OBD-I", 5: "not OBD compliant", 6: "EOBD (Europe)", 7: "EOBD and OBD-II", 8: "EOBD and OBD", 9: "EOBD, OBD and OBD II", 10: "JOBD (Japan)", 11: "JOBD and OBD II", 12: "JOBD and EOBD", 13: "JOBD, EOBD and OBD II"}
FUEL_TYPES = {0: "not available", 1: "gasoline", 2: "methanol", 3: "ethanol", 4: "diesel", 5: "LPG", 6: "CNG", 7: "propane", 8: "electric", 9: "bifuel gasoline", 10: "bifuel methanol", 11: "bifuel ethanol", 12: "bifuel LPG", 13: "bifuel CNG", 14: "bifuel propane", 15: "bifuel electricity", 16: "bifuel electric/combustion", 17: "hybrid gasoline", 18: "hybrid ethanol", 19: "hybrid diesel", 20: "hybrid electric", 21: "hybrid electric/combustion", 22: "hybrid regenerative", 23: "bifuel diesel"}


def _bitmap(d: bytes) -> str:
    return d.hex()


# pid: (name, bytes, unit, decoder)
PIDS: dict[int, tuple[str, int, str, Callable[[bytes], Any]]] = {
    0x00: ("supported PIDs 01-20", 4, "", _bitmap),
    0x01: ("monitor status (MIL, DTC count, readiness)", 4, "", _status),
    0x02: ("DTC that caused freeze frame", 2, "", lambda d: decode_dtc(d)),
    0x03: ("fuel system status", 2, "", lambda d: {"system1": FUEL_SYSTEM.get(d[0], f"0x{d[0]:02X}"), "system2": FUEL_SYSTEM.get(d[1], f"0x{d[1]:02X}")}),
    0x04: ("calculated engine load", 1, "%", _pct),
    0x05: ("engine coolant temperature", 1, "degC", _temp),
    0x06: ("short term fuel trim bank 1", 1, "%", _trim),
    0x07: ("long term fuel trim bank 1", 1, "%", _trim),
    0x08: ("short term fuel trim bank 2", 1, "%", _trim),
    0x09: ("long term fuel trim bank 2", 1, "%", _trim),
    0x0A: ("fuel pressure (gauge)", 1, "kPa", lambda d: d[0] * 3),
    0x0B: ("intake manifold absolute pressure", 1, "kPa", lambda d: d[0]),
    0x0C: ("engine speed", 2, "rpm", lambda d: _u(d) / 4),
    0x0D: ("vehicle speed", 1, "km/h", lambda d: d[0]),
    0x0E: ("timing advance", 1, "deg before TDC", lambda d: d[0] / 2 - 64),
    0x0F: ("intake air temperature", 1, "degC", _temp),
    0x10: ("mass air flow rate", 2, "g/s", lambda d: _u(d) / 100),
    0x11: ("throttle position", 1, "%", _pct),
    0x12: ("commanded secondary air status", 1, "", lambda d: {1: "upstream", 2: "downstream of catalyst", 4: "from outside atmosphere or off", 8: "pump commanded on for diagnostics"}.get(d[0], f"0x{d[0]:02X}")),
    0x13: ("oxygen sensors present (2 banks)", 1, "", lambda d: [f"bank{1 + i // 4} sensor{1 + i % 4}" for i in range(8) if d[0] & (1 << i)]),
    **{0x14 + i: (f"oxygen sensor {i + 1} voltage / short term trim", 2, "V, %", _o2) for i in range(8)},
    0x1C: ("OBD standard", 1, "", lambda d: OBD_STANDARDS.get(d[0], f"code {d[0]}")),
    0x1D: ("oxygen sensors present (4 banks)", 1, "", lambda d: f"0x{d[0]:02X}"),
    0x1E: ("auxiliary input status (PTO active)", 1, "", lambda d: bool(d[0] & 1)),
    0x1F: ("run time since engine start", 2, "s", _u),
    0x20: ("supported PIDs 21-40", 4, "", _bitmap),
    0x21: ("distance travelled with MIL on", 2, "km", _u),
    0x22: ("fuel rail pressure (relative to vacuum)", 2, "kPa", lambda d: round(_u(d) * 0.079, 2)),
    0x23: ("fuel rail gauge pressure (diesel/direct injection)", 2, "kPa", lambda d: _u(d) * 10),
    **{0x24 + i: (f"oxygen sensor {i + 1} lambda / voltage (wide range)", 4, "ratio, V", _o2_wide) for i in range(8)},
    0x2C: ("commanded EGR", 1, "%", _pct),
    0x2D: ("EGR error", 1, "%", _trim),
    0x2E: ("commanded evaporative purge", 1, "%", _pct),
    0x2F: ("fuel tank level input", 1, "%", _pct),
    0x30: ("warm-ups since codes cleared", 1, "count", lambda d: d[0]),
    0x31: ("distance travelled since codes cleared", 2, "km", _u),
    0x32: ("evap system vapour pressure", 2, "Pa", lambda d: int.from_bytes(d, "big", signed=True) / 4),
    0x33: ("absolute barometric pressure", 1, "kPa", lambda d: d[0]),
    **{0x34 + i: (f"oxygen sensor {i + 1} lambda / current (wide range)", 4, "ratio, mA", _o2_wide_current) for i in range(8)},
    0x3C: ("catalyst temperature bank 1 sensor 1", 2, "degC", lambda d: _u(d) / 10 - 40),
    0x3D: ("catalyst temperature bank 2 sensor 1", 2, "degC", lambda d: _u(d) / 10 - 40),
    0x3E: ("catalyst temperature bank 1 sensor 2", 2, "degC", lambda d: _u(d) / 10 - 40),
    0x3F: ("catalyst temperature bank 2 sensor 2", 2, "degC", lambda d: _u(d) / 10 - 40),
    0x40: ("supported PIDs 41-60", 4, "", _bitmap),
    0x41: ("monitor status this drive cycle", 4, "", lambda d: d.hex()),
    0x42: ("control module voltage", 2, "V", lambda d: _u(d) / 1000),
    0x43: ("absolute load value", 2, "%", lambda d: round(_u(d) * 100 / 255, 1)),
    0x44: ("commanded air-fuel equivalence ratio", 2, "lambda", lambda d: round(_u(d) * 2 / 65536, 4)),
    0x45: ("relative throttle position", 1, "%", _pct),
    0x46: ("ambient air temperature", 1, "degC", _temp),
    0x47: ("absolute throttle position B", 1, "%", _pct),
    0x48: ("absolute throttle position C", 1, "%", _pct),
    0x49: ("accelerator pedal position D", 1, "%", _pct),
    0x4A: ("accelerator pedal position E", 1, "%", _pct),
    0x4B: ("accelerator pedal position F", 1, "%", _pct),
    0x4C: ("commanded throttle actuator", 1, "%", _pct),
    0x4D: ("time run with MIL on", 2, "min", _u),
    0x4E: ("time since trouble codes cleared", 2, "min", _u),
    0x51: ("fuel type", 1, "", lambda d: FUEL_TYPES.get(d[0], f"code {d[0]}")),
    0x52: ("ethanol fuel", 1, "%", _pct),
    0x5A: ("relative accelerator pedal position", 1, "%", _pct),
    0x5B: ("hybrid battery pack remaining life", 1, "%", _pct),
    0x5C: ("engine oil temperature", 1, "degC", _temp),
    0x5E: ("engine fuel rate", 2, "L/h", lambda d: _u(d) / 20),
    0x60: ("supported PIDs 61-80", 4, "", _bitmap),
    0x80: ("supported PIDs 81-A0", 4, "", _bitmap),
    0xA0: ("supported PIDs A1-C0", 4, "", _bitmap),
    0xA6: ("odometer", 4, "km", lambda d: _u(d) / 10),
    0xC0: ("supported PIDs C1-E0", 4, "", _bitmap),
}

COMMON_PIDS = [0x01, 0x04, 0x05, 0x06, 0x07, 0x0C, 0x0D, 0x0F, 0x10, 0x11, 0x1F, 0x2F, 0x42]


def decode_pid(pid: int, data: bytes) -> dict[str, Any]:
    """Decode the data bytes of one service 01/02 PID."""
    entry = PIDS.get(pid)
    if entry is None:
        return {"pid": f"0x{pid:02X}", "name": "unknown PID", "raw": data.hex(" ")}
    name, n, unit, fn = entry
    out: dict[str, Any] = {"pid": f"0x{pid:02X}", "name": name}
    if len(data) < n:
        out.update(raw=data.hex(" "), error=f"expected {n} data bytes, got {len(data)}")
        return out
    try:
        out["value"] = fn(bytes(data[:n]))
    except Exception as e:  # malformed data should not break a whole scan
        out["error"] = repr(e)
    if unit:
        out["unit"] = unit
    out["raw"] = data[:n].hex(" ")
    return out


def parse_mode01(payload: bytes) -> list[dict[str, Any]]:
    """Split a positive service 01 (0x41) or 02 (0x42) response into PIDs. Service 02 responses
    carry a frame number byte after each PID."""
    if not payload or payload[0] not in (0x41, 0x42):
        raise ObdError(f"not a service 01/02 response: {payload.hex(' ')}")
    step_frame = payload[0] == 0x42
    out = []
    i = 1
    while i < len(payload):
        pid = payload[i]
        i += 1
        frame = None
        if step_frame:
            frame = payload[i] if i < len(payload) else None
            i += 1
        entry = PIDS.get(pid)
        n = entry[1] if entry else len(payload) - i
        item = decode_pid(pid, payload[i : i + n])
        if frame is not None:
            item["frame"] = frame
        out.append(item)
        i += n
    return out


def supported_from_bitmap(base: int, bitmap: bytes) -> list[int]:
    """PIDs base+1..base+32 marked in a 4-byte support bitmap (bit 7 of byte 0 = base+1)."""
    v = _u(bitmap[:4])
    return [base + i + 1 for i in range(32) if v & (1 << (31 - i))]


# ---------------------------------------------------------------------- DTCs
def decode_dtc(two: bytes) -> str:
    """Two-byte DTC (SAE J2012) to text: top two bits P/C/B/U, then 4 hex digits."""
    a, b = two[0], two[1]
    return "PCBU"[a >> 6] + str((a >> 4) & 0x03) + f"{a & 0x0F:X}{b:02X}"


def encode_dtc(code: str) -> bytes:
    code = code.strip().upper()
    letter = "PCBU".index(code[0])
    v = (letter << 14) | (int(code[1], 16) << 12) | int(code[2:5], 16)
    return v.to_bytes(2, "big")


def parse_dtc_response(payload: bytes) -> list[str]:
    """Service 03/07/0A positive response (0x43/0x47/0x4A). On CAN (ISO 15765-4) the first data
    byte is the number of DTCs; on older K-line/J1850 responses there is no count, which is
    detected when the remaining length is odd."""
    if not payload or payload[0] not in (0x43, 0x47, 0x4A):
        raise ObdError(f"not a DTC response: {payload.hex(' ')}")
    body = payload[1:]
    if len(body) % 2 == 1:
        count, body = body[0], body[1:]
    else:
        count = None
    codes = [decode_dtc(body[i : i + 2]) for i in range(0, len(body) - 1, 2) if body[i] or body[i + 1]]
    return codes[:count] if count is not None else codes


DTC_SERVICES = {"stored": 0x03, "pending": 0x07, "permanent": 0x0A}

# ---------------------------------------------------------------------- service 09
INFO_TYPES = {
    0x00: ("supported info types", "bitmap"),
    0x02: ("VIN", "ascii"),
    0x04: ("calibration id (CALID)", "ascii16"),
    0x06: ("calibration verification number (CVN)", "hex4"),
    0x08: ("in-use performance tracking (spark)", "u16"),
    0x0A: ("ECU name", "ascii"),
    0x0B: ("in-use performance tracking (compression)", "u16"),
}


def parse_mode09(payload: bytes) -> dict[str, Any]:
    """Service 09 positive response 0x49 <infotype> <number of data items> <data>."""
    if len(payload) < 2 or payload[0] != 0x49:
        raise ObdError(f"not a service 09 response: {payload.hex(' ')}")
    it = payload[1]
    name, kind = INFO_TYPES.get(it, (f"info type 0x{it:02X}", "hex"))
    out: dict[str, Any] = {"info_type": f"0x{it:02X}", "name": name}
    # On CAN (ISO 15765-4) the byte after the info type is the number of data items, except for
    # the support bitmaps 0x00, 0x20, 0x40...
    data = payload[2:]
    if it % 0x20 and data:
        out["items"] = data[0]
        data = data[1:]
    if kind == "bitmap":
        out["value"] = [f"0x{x:02X}" for x in supported_from_bitmap(it, data)]
    elif kind == "ascii":
        out["value"] = data.decode("latin-1").replace("\x00", "").strip()
    elif kind == "ascii16":
        out["value"] = [data[i : i + 16].decode("latin-1").replace("\x00", "").strip() for i in range(0, len(data), 16)]
    elif kind == "hex4":
        out["value"] = [data[i : i + 4].hex().upper() for i in range(0, len(data), 4)]
    elif kind == "u16":
        out["value"] = [_u(data[i : i + 2]) for i in range(0, len(data) - 1, 2)]
    else:
        out["value"] = data.hex(" ")
    return out


# ---------------------------------------------------------------------- negative responses
NRC = {
    0x10: "general reject",
    0x11: "service not supported",
    0x12: "sub-function not supported / invalid format",
    0x21: "busy, repeat request",
    0x22: "conditions not correct (e.g. engine running for a mode 04 clear)",
    0x31: "request out of range",
    0x78: "response pending",
}


# ---------------------------------------------------------------------- transport
def _ecu_name(rx: int, extended: bool) -> str:
    return f"0x{rx:08X}" if extended else f"0x{rx:03X}"


def _rx_map(extended: bool) -> Callable[[int], int | None]:
    if extended:

        def m(cid: int) -> int | None:
            p = isotp.parse_normal_fixed(cid)
            if p and not p["functional"] and p["target"] == TESTER_29:
                return isotp.normal_fixed_id(p["source"], TESTER_29)
            return None

        return m
    return lambda cid: cid - 8 if 0x7E8 <= cid <= 0x7EF else None


def query(
    conn: "Connection",
    payload: bytes,
    extended: bool = False,
    ecu: int | None = None,
    padding: int | None = 0xCC,
    window: float = 0.2,
    timeout: float = 1.0,
) -> list[dict[str, Any]]:
    """Send one OBD request and return [{"ecu": reply id, "payload": bytes}] (positive and negative).

    ecu=None sends a functional request (all emission ECUs answer). ecu=0..7 (11-bit, meaning
    0x7E0+ecu) or an ECU address byte such as 0x10 (29-bit) sends a physical request."""
    if ecu is None:
        fid = FUNCTIONAL_29 if extended else FUNCTIONAL_11
        msgs = isotp.request_functional(conn, payload, fid, _rx_map(extended), extended, padding, window, timeout)
    else:
        if extended:
            cfg = isotp.IsoTpConfig(isotp.normal_fixed_id(ecu, TESTER_29), isotp.normal_fixed_id(TESTER_29, ecu), True, padding=padding, timeout=timeout)
        else:
            tx = ecu if ecu >= 0x7E0 else 0x7E0 + ecu
            cfg = isotp.IsoTpConfig(tx, tx + 8, False, padding=padding, timeout=timeout)
        try:
            msgs = [(cfg.rx_id, isotp.request(conn, cfg, payload, timeout=max(window, timeout)))]
        except isotp.IsoTpError as e:
            if "no reply" in str(e):
                msgs = []
            else:
                raise
    out = []
    for rx, msg in msgs:
        # Skip "response pending" and keep waiting would need a physical link; report it instead.
        out.append({"ecu": _ecu_name(rx, extended), "payload": msg})
    return out


def _check(payload: bytes, service: int) -> str | None:
    """None for a positive response to `service`, else an error description."""
    if not payload:
        return "empty response"
    if payload[0] == 0x7F:
        code = payload[2] if len(payload) > 2 else -1
        return f"negative response 0x{code:02X}: {NRC.get(code, 'unknown')}"
    if payload[0] != service + 0x40:
        return f"unexpected response {payload.hex(' ')}"
    return None


def _no_reply(extended: bool) -> ObdError:
    kind = "29-bit (0x18DB33F1)" if extended else "11-bit (0x7DF)"
    return ObdError(
        f"no OBD-II reply to a {kind} request. Check: ignition on (engine running for live data), bitrate "
        "(500k on most cars since 2008, some 250k), the other addressing (11-bit vs 29-bit), CAN_H on OBD pin 6 "
        "and CAN_L on pin 14, ground on pin 4/5. Pre-2008 cars may use K-line/J1850 instead of CAN."
    )


def supported_pids(conn: "Connection", extended: bool = False, ecu: int | None = None, timeout: float = 1.0) -> dict[str, list[int]]:
    """Walk the service 01 support bitmaps (PID 00, 20, 40, ...). Returns {ecu: [pid, ...]}."""
    result: dict[str, list[int]] = {}
    base = 0
    active: set[str] | None = None
    while base <= 0xE0:
        replies = query(conn, bytes([0x01, base]), extended, ecu, timeout=timeout)
        if base == 0 and not replies:
            raise _no_reply(extended)
        more = set()
        for r in replies:
            if _check(r["payload"], 0x01) or len(r["payload"]) < 6 or r["payload"][1] != base:
                continue
            if active is not None and r["ecu"] not in active:
                continue
            pids = supported_from_bitmap(base, r["payload"][2:6])
            result.setdefault(r["ecu"], []).extend(p for p in pids if p % 0x20)
            if (base + 0x20) in pids:
                more.add(r["ecu"])
        if not more:
            break
        active = more
        base += 0x20
    return result


def read_pids(conn: "Connection", pids: list[int], extended: bool = False, ecu: int | None = None, timeout: float = 1.0) -> dict[str, Any]:
    """Read service 01 PIDs one request each (robust: works with every ECU). Returns per-ECU values."""
    out: dict[str, Any] = {}
    errors: dict[str, str] = {}
    answered = False
    for pid in pids:
        replies = query(conn, bytes([0x01, pid]), extended, ecu, timeout=timeout)
        answered = answered or bool(replies)
        if not replies:
            errors[f"0x{pid:02X}"] = "no ECU answered (PID not supported?)"
        for r in replies:
            err = _check(r["payload"], 0x01)
            if err:
                out.setdefault(r["ecu"], {})[f"0x{pid:02X}"] = {"error": err}
                continue
            for item in parse_mode01(r["payload"]):
                out.setdefault(r["ecu"], {})[item["pid"]] = item
    if not answered:
        raise _no_reply(extended)
    res: dict[str, Any] = {"ecus": out}
    if errors:
        res["unanswered"] = errors
    return res


def read_dtcs(conn: "Connection", kind: str = "stored", extended: bool = False, ecu: int | None = None, timeout: float = 1.0) -> dict[str, Any]:
    if kind not in DTC_SERVICES:
        raise ValueError(f"kind must be one of {list(DTC_SERVICES)}")
    svc = DTC_SERVICES[kind]
    replies = query(conn, bytes([svc]), extended, ecu, timeout=timeout)
    if not replies:
        raise _no_reply(extended)
    out: dict[str, Any] = {}
    for r in replies:
        err = _check(r["payload"], svc)
        out[r["ecu"]] = {"error": err} if err else {"dtcs": parse_dtc_response(r["payload"])}
    return {"kind": kind, "service": f"0x{svc:02X}", "ecus": out}


def clear_dtcs(conn: "Connection", extended: bool = False, ecu: int | None = None, timeout: float = 1.0) -> dict[str, Any]:
    """Service 04. Clears stored and pending DTCs, freeze frames, readiness monitors and other
    stored diagnostic data. The MIL goes off and readiness monitors must re-run (the car can fail
    an emissions inspection until they do)."""
    replies = query(conn, bytes([0x04]), extended, ecu, timeout=timeout)
    if not replies:
        raise _no_reply(extended)
    return {r["ecu"]: (_check(r["payload"], 0x04) or "cleared") for r in replies}


def vehicle_info(conn: "Connection", extended: bool = False, ecu: int | None = None, info_types: list[int] | None = None, timeout: float = 1.0) -> dict[str, Any]:
    """Service 09: VIN (02), calibration ids (04), CVNs (06), ECU name (0A)."""
    out: dict[str, Any] = {}
    any_reply = False
    for it in info_types or [0x02, 0x04, 0x06, 0x0A]:
        replies = query(conn, bytes([0x09, it]), extended, ecu, timeout=timeout)
        any_reply = any_reply or bool(replies)
        for r in replies:
            err = _check(r["payload"], 0x09)
            d = parse_mode09(r["payload"]) if not err else {"info_type": f"0x{it:02X}", "error": err}
            out.setdefault(r["ecu"], {})[d.get("name", f"0x{it:02X}")] = d.get("value", d.get("error"))
    if not any_reply:
        raise _no_reply(extended)
    return {"ecus": out}
