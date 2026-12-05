"""Name a single CAN frame by the higher-layer protocol it most likely belongs to.

describe_frame(can_id, extended, data) -> dict with:
  protocol      best guess: "OBD-II", "UDS", "ISO-TP", "J1939", "NMEA 2000", "DeviceNet",
                "CANopen" or "unknown"
  name          short human description
  details       protocol-specific fields
  alternatives  other readings of the same frame (11-bit ids are ambiguous: the CANopen
                predefined connection set and DeviceNet both cover the whole 11-bit range)
  confidence    "high" when the id/data pattern is specific (OBD ids, J1939 PGN in the table,
                NMEA 2000 PGN with DP=1, DeviceNet duplicate MAC check), "low" otherwise

One frame cannot prove a protocol; analyse_can should look at the majority across ids.
"""

from __future__ import annotations

from typing import Any

from . import canopen, devicenet, isotp, j1939, nmea2000, obd2, uds

OBD_MODES = {0x01: "current data", 0x02: "freeze frame", 0x03: "stored DTCs", 0x04: "clear DTCs", 0x05: "O2 sensor tests", 0x06: "on-board monitoring tests", 0x07: "pending DTCs", 0x08: "control of on-board systems", 0x09: "vehicle information", 0x0A: "permanent DTCs"}


def _isotp_payload(data: bytes) -> tuple[dict[str, Any], bytes | None]:
    p = isotp.parse_pci(data)
    first = p.get("data") if p["type"] in ("SF", "FF") else None
    return p, first


def _diag(payload: bytes | None, request: bool, prefer_obd: bool) -> tuple[str, str, dict[str, Any]]:
    """Name a diagnostic payload start: OBD-II (J1979) or UDS (ISO 14229)."""
    if not payload:
        return "ISO-TP", "", {}
    sid = payload[0]
    if sid == 0x7F and len(payload) >= 3:
        rq = payload[1]
        nrc = payload[2]
        proto = "OBD-II" if rq in OBD_MODES and prefer_obd else "UDS"
        return proto, f"negative response to 0x{rq:02X}: {uds.NRC.get(nrc, hex(nrc))}", {"service": f"0x{rq:02X}", "nrc": f"0x{nrc:02X}"}
    base = sid if request else sid - 0x40
    kind = "request" if request else "response"
    if base in OBD_MODES and (prefer_obd or base <= 0x0A):
        d: dict[str, Any] = {"mode": f"0x{base:02X}", "mode_name": OBD_MODES[base]}
        if base in (0x01, 0x02) and len(payload) > 1:
            d["pid"] = f"0x{payload[1]:02X}"
            d["pid_name"] = obd2.PIDS.get(payload[1], ("unknown PID",))[0]
            if not request and base == 0x01:
                try:
                    d["values"] = obd2.parse_mode01(payload)
                except obd2.ObdError:
                    pass
        if base == 0x09 and len(payload) > 1:
            d["info_type"] = obd2.INFO_TYPES.get(payload[1], (f"0x{payload[1]:02X}",))[0]
        return "OBD-II", f"OBD-II mode {base:02X} {kind} ({OBD_MODES[base]})", d
    if base in uds.SERVICES:
        d = {"service": f"0x{base:02X}", "service_name": uds.SERVICES[base]}
        if base == 0x22 and len(payload) >= 3:
            did = int.from_bytes(payload[1:3], "big")
            d["did"] = f"0x{did:04X}"
            d["did_name"] = uds.DIDS.get(did, ("",))[0]
        return "UDS", f"UDS {uds.SERVICES[base]} {kind}", d
    return "ISO-TP", f"diagnostic {kind} SID 0x{sid:02X}", {"sid": f"0x{sid:02X}"}


def _describe_diag(can_id: int, data: bytes, request: bool, prefer_obd: bool, addressing: dict[str, Any]) -> dict[str, Any]:
    pci, payload = _isotp_payload(data)
    details: dict[str, Any] = {**addressing, "isotp": {k: (v.hex(" ") if isinstance(v, bytes) else v) for k, v in pci.items()}}
    if pci["type"] in ("CF", "FC"):
        label = {"CF": "consecutive frame", "FC": "flow control"}[pci["type"]]
        return {"protocol": "ISO-TP", "name": f"ISO-TP {label} ({'OBD-II/UDS' if prefer_obd else 'UDS'} {('request' if request else 'response')} side)", "details": details, "confidence": "high"}
    if pci["type"] == "invalid":
        return {"protocol": "unknown", "name": "diagnostic id but not a valid ISO-TP frame", "details": details, "confidence": "low"}
    proto, name, d = _diag(payload, request, prefer_obd)
    details.update(d)
    if pci["type"] == "FF":
        name += f" (first frame of {pci['length']} bytes)"
    return {"protocol": proto, "name": name, "details": details, "confidence": "high"}


def _describe_11(can_id: int, data: bytes) -> dict[str, Any]:
    if can_id == obd2.FUNCTIONAL_11:
        return _describe_diag(can_id, data, True, True, {"addressing": "functional (all OBD ECUs)"})
    if 0x7E0 <= can_id <= 0x7E7:
        out = _describe_diag(can_id, data, True, True, {"addressing": f"physical request to ECU #{can_id - 0x7E0 + 1}"})
        if can_id in (0x7E4, 0x7E5):
            out.setdefault("alternatives", []).append({"protocol": "CANopen", "name": "LSS " + ("slave->master" if can_id == 0x7E4 else "master->slave")})
        return out
    if 0x7E8 <= can_id <= 0x7EF:
        return _describe_diag(can_id, data, False, True, {"addressing": f"reply from ECU #{can_id - 0x7E8 + 1}"})

    co = canopen.decode_frame(can_id, data)
    dn = devicenet.describe_frame(can_id, data)
    alternatives: list[dict[str, Any]] = []
    # DeviceNet duplicate MAC check is specific enough to win.
    if dn.get("duplicate_mac_check"):
        alt = [{"protocol": "CANopen", "name": co["type"], "details": co}] if co["type"] != "unknown" else []
        return {"protocol": "DeviceNet", "name": "duplicate MAC id check " + ("response" if dn["duplicate_mac_check"]["response"] else "request"), "details": dn, "alternatives": alt, "confidence": "high"}
    confidence = "low"
    if co["type"] == "heartbeat" and len(data) == 1 and data[0] in canopen.NMT_STATES:
        confidence = "high"
    elif co["type"] in ("SDO response", "SDO request") and len(data) == 8:
        confidence = "medium"
    elif co["type"] == "NMT" and len(data) == 2 and data[0] in canopen.NMT_COMMANDS.values():
        confidence = "high"
    elif co["type"] == "SYNC" and len(data) <= 1:
        confidence = "medium"
    if can_id in (0x7E4, 0x7E5):
        co = {"type": "LSS " + ("slave->master" if can_id == 0x7E4 else "master->slave"), "command": f"0x{data[0]:02X}" if data else None}
    if dn.get("group") is not None:
        alternatives.append({"protocol": "DeviceNet", "name": dn.get("meaning", ""), "details": dn})
    pci = isotp.parse_pci(data) if data else {"type": "invalid"}
    if pci["type"] in ("SF", "FF") and pci.get("data"):
        alternatives.append({"protocol": "ISO-TP", "name": f"ISO-TP {pci['type']} (if this id is a diagnostic channel)", "details": {"length": pci["length"]}})
    if co["type"] == "unknown":
        if alternatives:
            best = alternatives.pop(0)
            return {**best, "alternatives": alternatives, "confidence": "low"}
        return {"protocol": "unknown", "name": "", "details": {}, "confidence": "low"}
    return {"protocol": "CANopen", "name": co["type"], "details": co, "alternatives": alternatives, "confidence": confidence}


def _describe_29(can_id: int, data: bytes) -> dict[str, Any]:
    if can_id == obd2.FUNCTIONAL_29:
        return _describe_diag(can_id, data, True, True, {"addressing": "29-bit functional (all OBD ECUs)"})
    nf = isotp.parse_normal_fixed(can_id)
    if nf is not None:
        tester = nf["source"] == 0xF1 or nf["target"] == 0xF1
        request = nf["source"] in (0xF1, 0xF9, 0xFA) or nf["functional"]
        addr = {"addressing": "ISO 15765 normal fixed (29-bit)", "target": f"0x{nf['target']:02X}", "source": f"0x{nf['source']:02X}"}
        out = _describe_diag(can_id, data, request, tester, addr)
        out.setdefault("alternatives", []).append({"protocol": "J1939", "name": f"PGN {0xDB00 if nf['functional'] else 0xDA00} (ISO 15765 diagnostics over J1939 ids)"})
        return out
    info = j1939.parse_id(can_id)
    pgn = info["pgn"]
    if pgn >= 0x10000:  # data page 1: used by NMEA 2000, rarely by J1939 itself
        details: dict[str, Any] = {"id": info, "pgn_name": nmea2000.PGN_NAMES.get(pgn, "")}
        if pgn in nmea2000.FAST_PACKET:
            details["fast_packet"] = {"sequence": data[0] >> 5, "frame": data[0] & 0x1F} if data else None
            if data and data[0] & 0x1F == 0 and len(data) >= 2:
                details["fast_packet"]["total_length"] = data[1]
        elif pgn in nmea2000.DECODERS:
            details["decoded"] = nmea2000.decode(pgn, data).get("fields")
        known = pgn in nmea2000.PGN_NAMES
        return {"protocol": "NMEA 2000", "name": nmea2000.PGN_NAMES.get(pgn, f"PGN {pgn}"), "details": details, "confidence": "high" if known else "medium", "alternatives": [{"protocol": "J1939", "name": "J1939 data page 1 PGN", "details": info}]}
    details = {"id": info}
    if pgn in (j1939.PGN_TP_CM, j1939.PGN_TP_DT, j1939.PGN_REQUEST, j1939.PGN_ACK, j1939.PGN_ADDRESS_CLAIMED) or pgn in j1939.SPNS or pgn in (j1939.PGN_DM1, j1939.PGN_DM2):
        if pgn == j1939.PGN_TP_CM and data:
            details["tp_control"] = {16: "RTS", 17: "CTS", 19: "EndOfMsgAck", 32: "BAM", 255: "Abort"}.get(data[0], data[0])
            if len(data) >= 8:
                tp = int.from_bytes(data[5:8], "little")
                details["transferred_pgn"] = tp
                details["transferred_name"] = j1939.PGN_NAMES.get(tp) or nmea2000.PGN_NAMES.get(tp, "")
        elif pgn != j1939.PGN_TP_DT:
            try:
                details["decoded"] = j1939.decode_message(pgn, data)
            except j1939.J1939Error as e:
                details["error"] = str(e)
        return {"protocol": "J1939", "name": info.get("name", f"PGN {pgn}"), "details": details, "confidence": "high", "alternatives": [{"protocol": "NMEA 2000", "name": "ISO 11783 network management (shared with J1939)"}] if pgn in (j1939.PGN_ADDRESS_CLAIMED, j1939.PGN_REQUEST, j1939.PGN_TP_CM, j1939.PGN_TP_DT, j1939.PGN_ACK) else []}
    return {"protocol": "J1939", "name": info.get("name", f"PGN {pgn} (not in table)"), "details": details, "confidence": "medium" if "name" in info else "low", "alternatives": []}


def describe_frame(can_id: int, extended: bool, data: bytes) -> dict[str, Any]:
    """Best-guess higher-layer meaning of one CAN frame. See the module docstring."""
    data = bytes(data)
    try:
        if extended:
            out = _describe_29(can_id, data)
        else:
            out = _describe_11(can_id, data)
    except Exception as e:  # never let a recogniser bug break traffic analysis
        out = {"protocol": "unknown", "name": "", "details": {"error": repr(e)}, "confidence": "low"}
    out.setdefault("alternatives", [])
    out.setdefault("confidence", "low")
    return out
