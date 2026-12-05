"""SAE J1939 on 29-bit CAN (normally 250 kbit/s; 500 kbit/s per J1939-14).

Identifier: priority(3) | EDP(1) | DP(1) | PF(8) | PS(8) | SA(8)
  PF < 240 (PDU1): PS is the destination address, PGN = DP<<16 | PF<<8
  PF >= 240 (PDU2): PS is a group extension,   PGN = DP<<16 | PF<<8 | PS

Implemented here:
  * id parsing/building and a PGN name table
  * request PGN 59904 (0xEA00) and acknowledgement PGN 59392 (0xE800)
  * transport protocol (J1939-21): TP.CM 60416 (0xEC00) BAM and RTS/CTS, TP.DT 60160 (0xEB00)
    reassembly, with our side answering CTS and EndOfMsgAck when an RTS is addressed to us
  * address claim 60928 (0xEE00) and the 64-bit NAME fields (J1939-81)
  * DM1/DM2 diagnostic messages (J1939-73): lamps, SPN/FMI/OC (SPN conversion method 4)
  * SPN decoding for common PGNs (J1939-71), with the "not available"/"error" ranges

The SPN table was written from J1939-71 parameter descriptions as reproduced in public sources
(CSS Electronics J1939 DBC demo, open-source DBC files, canboat/j1939 projects). Start
positions and scalings are believed correct for the listed SPNs; anything outside this table
is reported as raw bytes. Treat the function/manufacturer name tables as a convenience, not
an authority: check the official J1939 digital annex when it matters.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable

from . import ProtocolError

if TYPE_CHECKING:
    from ..connection import Connection

PGN_REQUEST = 59904  # 0xEA00
PGN_ACK = 59392  # 0xE800
PGN_TP_CM = 60416  # 0xEC00
PGN_TP_DT = 60160  # 0xEB00
PGN_ADDRESS_CLAIMED = 60928  # 0xEE00
PGN_COMMANDED_ADDRESS = 65240  # 0xFED8
PGN_DM1 = 65226  # 0xFECA
PGN_DM2 = 65227  # 0xFECB
PGN_DM3 = 65228  # clear previously active DTCs
PGN_DM11 = 65235  # clear active DTCs

GLOBAL = 0xFF
NULL_ADDRESS = 0xFE
DEFAULT_TOOL_ADDRESS = 0xF9  # 249: off-board diagnostic-service tool #1

PGN_NAMES = {
    0: "TSC1 torque/speed control 1",
    256: "TC1 transmission control 1",
    61440: "ERC1 electronic retarder controller 1",
    61441: "EBC1 electronic brake controller 1",
    61442: "ETC1 electronic transmission controller 1",
    61443: "EEC2 electronic engine controller 2 (accelerator pedal)",
    61444: "EEC1 electronic engine controller 1 (engine speed)",
    61445: "ETC2 electronic transmission controller 2 (gear)",
    59392: "ACKM acknowledgement",
    59904: "RQST request",
    60160: "TP.DT transport protocol data transfer",
    60416: "TP.CM transport protocol connection management",
    60928: "AC address claimed",
    65226: "DM1 active diagnostic trouble codes",
    65227: "DM2 previously active diagnostic trouble codes",
    65228: "DM3 diagnostic data clear previously active",
    65229: "DM4 freeze frame parameters",
    65230: "DM5 diagnostic readiness",
    65235: "DM11 diagnostic data clear active",
    65240: "CA commanded address",
    65242: "SOFT software identification",
    65243: "EFL/P2 engine fluid level/pressure 2",
    65247: "EEC3 electronic engine controller 3",
    65248: "VD vehicle distance",
    65249: "RC retarder configuration",
    65250: "TCFG transmission configuration",
    65251: "EC1 engine configuration 1",
    65252: "SHUTDN shutdown",
    65253: "HOURS engine hours, revolutions",
    65254: "TD time/date",
    65255: "VH vehicle hours",
    65256: "VDS vehicle direction/speed",
    65257: "LFC fuel consumption (liquid)",
    65259: "CI component identification",
    65260: "VI vehicle identification",
    65261: "CCSS cruise control/vehicle speed setup",
    65262: "ET1 engine temperature 1",
    65263: "EFL/P1 engine fluid level/pressure 1",
    65264: "PTO power takeoff information",
    65265: "CCVS cruise control/vehicle speed",
    65266: "LFE fuel economy (liquid)",
    65267: "VP vehicle position",
    65268: "TIRE tire condition",
    65269: "AMB ambient conditions",
    65270: "IC1 inlet/exhaust conditions 1",
    65271: "VEP1 vehicle electrical power 1",
    65272: "TRF1 transmission fluids 1",
    65273: "AI axle information",
    65274: "B brakes",
    65275: "RF retarder fluids",
    65276: "DD dash display",
    65277: "A1 alternate fuel 1",
    65278: "AWPP auxiliary water pump pressure",
    65279: "WFI water in fuel indicator",
}

# Preferred addresses (J1939 appendix B table, the commonly used entries).
ADDRESS_NAMES = {
    0: "engine #1",
    1: "engine #2",
    3: "transmission #1",
    11: "brakes system controller",
    15: "retarder, engine",
    16: "retarder, driveline",
    17: "cruise control",
    23: "instrument cluster #1",
    33: "body controller",
    249: "off-board diagnostic-service tool #1",
    250: "off-board diagnostic-service tool #2",
    254: "null address (cannot claim)",
    255: "global",
}

INDUSTRY_GROUPS = {0: "global", 1: "on-highway equipment", 2: "agricultural and forestry", 3: "construction", 4: "marine", 5: "industrial/process control/stationary"}

# Industry-group-independent functions 0-127 (J1939 appendix B). Partial list.
FUNCTIONS = {
    0: "engine",
    1: "auxiliary power unit",
    2: "electric propulsion control",
    3: "transmission",
    4: "battery pack monitor",
    5: "shift control/console",
    6: "power takeoff (main or rear)",
    7: "axle, steering",
    8: "axle, drive",
    9: "brakes, system controller",
    10: "brakes, steer axle",
    11: "brakes, drive axle",
    12: "retarder, engine",
    13: "retarder, driveline",
    14: "cruise control",
    15: "fuel system",
    16: "steering controller",
    17: "suspension, steer axle",
    18: "suspension, drive axle",
    19: "instrument cluster",
    20: "trip recorder",
    21: "cab climate control",
    22: "aerodynamic control",
    23: "vehicle navigation",
    24: "vehicle security",
    25: "network interconnect ECU",
    26: "body controller",
    27: "power takeoff (secondary or front)",
    28: "off vehicle gateway",
    29: "virtual terminal (in cab)",
    30: "management computer",
    31: "propulsion battery charger",
    32: "headway controller",
    33: "system monitor",
    34: "hydraulic pump controller",
    35: "suspension, system controller",
    36: "pneumatic, system controller",
    37: "cab controller",
    38: "tire pressure control",
    39: "ignition control module",
    40: "seat control",
    41: "lighting, operator controls",
    42: "water pump control",
    43: "transmission display",
    44: "exhaust emission control",
    45: "vehicle dynamic stability control",
    46: "oil sensor unit",
    47: "information system controller",
    48: "ramp control",
    49: "clutch/converter control",
    50: "auxiliary heater",
    51: "forward-looking collision warning system",
    52: "chassis controller",
    53: "alternator/charging system",
    54: "communications unit, cellular",
    55: "communications unit, satellite",
    56: "communications unit, radio",
    57: "steering column unit",
    58: "fan drive control",
    59: "starter",
    60: "cab display",
    61: "file server/printer",
    62: "on-board diagnostic unit",
    63: "engine valve controller",
    64: "endurance braking",
    65: "gas flow measurement",
    66: "I/O controller",
    67: "electrical system controller",
}

LAMP = {0: "off", 1: "on", 2: "error", 3: "not available"}
FLASH = {0: "slow flash", 1: "fast flash", 2: "reserved", 3: "unavailable/do not flash"}
FMI = {
    0: "data valid but above normal operational range (most severe)",
    1: "data valid but below normal operational range (most severe)",
    2: "data erratic, intermittent or incorrect",
    3: "voltage above normal or shorted to high source",
    4: "voltage below normal or shorted to low source",
    5: "current below normal or open circuit",
    6: "current above normal or grounded circuit",
    7: "mechanical system not responding or out of adjustment",
    8: "abnormal frequency, pulse width or period",
    9: "abnormal update rate",
    10: "abnormal rate of change",
    11: "root cause not known",
    12: "bad intelligent device or component",
    13: "out of calibration",
    14: "special instructions",
    15: "data valid but above normal operating range (least severe)",
    16: "data valid but above normal operating range (moderately severe)",
    17: "data valid but below normal operating range (least severe)",
    18: "data valid but below normal operating range (moderately severe)",
    19: "received network data in error",
    20: "data drifted high",
    21: "data drifted low",
    31: "condition exists",
}
TP_ABORT = {1: "already in one or more connection managed sessions", 2: "system resources needed elsewhere", 3: "timeout", 4: "CTS received while data transfer in progress", 5: "maximum retransmit request limit reached", 6: "unexpected data transfer packet", 7: "bad sequence number", 8: "duplicate sequence number", 9: "message size > 1785 bytes"}
ACK_CONTROL = {0: "ACK", 1: "NACK", 2: "access denied", 3: "cannot respond"}


class J1939Error(ProtocolError):
    pass


# ---------------------------------------------------------------------- identifiers
def parse_id(can_id: int) -> dict[str, Any]:
    prio = (can_id >> 26) & 0x7
    edp = (can_id >> 25) & 0x1
    dp = (can_id >> 24) & 0x1
    pf = (can_id >> 16) & 0xFF
    ps = (can_id >> 8) & 0xFF
    sa = can_id & 0xFF
    pdu1 = pf < 240
    pgn = (edp << 17) | (dp << 16) | (pf << 8) | (0 if pdu1 else ps)
    out: dict[str, Any] = {"priority": prio, "pgn": pgn, "pgn_hex": f"0x{pgn:05X}", "source": sa, "pdu_format": "PDU1" if pdu1 else "PDU2"}
    if pdu1:
        out["destination"] = ps
    if edp:
        out["note"] = "EDP bit set: ISO 15765-3 / not a J1939 PGN"
    name = PGN_NAMES.get(pgn)
    if name:
        out["name"] = name
    if sa in ADDRESS_NAMES:
        out["source_name"] = ADDRESS_NAMES[sa]
    return out


def make_id(pgn: int, source: int, destination: int = GLOBAL, priority: int = 6) -> int:
    pf = (pgn >> 8) & 0xFF
    dp = (pgn >> 16) & 0x3
    ps = destination if pf < 240 else pgn & 0xFF
    return (priority & 7) << 26 | dp << 24 | pf << 16 | (ps & 0xFF) << 8 | (source & 0xFF)


# ---------------------------------------------------------------------- NAME
def decode_name(name: int | bytes) -> dict[str, Any]:
    """64-bit NAME from an address claim (data bytes are the NAME, little-endian)."""
    if isinstance(name, (bytes, bytearray)):
        name = int.from_bytes(name[:8], "little")
    func = (name >> 40) & 0xFF
    ig = (name >> 60) & 0x7
    mfr = (name >> 21) & 0x7FF
    out = {
        "name_hex": f"0x{name:016X}",
        "identity_number": name & 0x1FFFFF,
        "manufacturer_code": mfr,
        "ecu_instance": (name >> 32) & 0x7,
        "function_instance": (name >> 35) & 0x1F,
        "function": func,
        "vehicle_system": (name >> 49) & 0x7F,
        "vehicle_system_instance": (name >> 56) & 0xF,
        "industry_group": ig,
        "industry_group_name": INDUSTRY_GROUPS.get(ig, "reserved"),
        "arbitrary_address_capable": bool(name >> 63),
    }
    if func < 128 and func in FUNCTIONS:
        out["function_name"] = FUNCTIONS[func]
    elif func >= 128:
        out["function_name"] = "industry group / vehicle system specific (see J1939 appendix B)"
    return out


def encode_name(identity_number: int, manufacturer_code: int, function: int, industry_group: int = 0, ecu_instance: int = 0, function_instance: int = 0, vehicle_system: int = 0, vehicle_system_instance: int = 0, arbitrary_address_capable: bool = False) -> int:
    return (
        (identity_number & 0x1FFFFF)
        | (manufacturer_code & 0x7FF) << 21
        | (ecu_instance & 7) << 32
        | (function_instance & 0x1F) << 35
        | (function & 0xFF) << 40
        | (vehicle_system & 0x7F) << 49
        | (vehicle_system_instance & 0xF) << 56
        | (industry_group & 7) << 60
        | int(arbitrary_address_capable) << 63
    )


# ---------------------------------------------------------------------- SPNs
@dataclass
class Spn:
    spn: int
    name: str
    byte: int  # 1-based start byte, as written in J1939-71
    bit: int  # 1-based start bit within that byte
    length: int  # bits
    scale: float = 1.0
    offset: float = 0.0
    unit: str = ""
    states: dict[int, str] | None = field(default=None)


def _sw(spn: int, name: str, byte: int, bit: int) -> Spn:
    return Spn(spn, name, byte, bit, 2, states={0: "off", 1: "on", 2: "error", 3: "not available"})


SPNS: dict[int, list[Spn]] = {
    61444: [  # EEC1
        Spn(899, "engine torque mode", 1, 1, 4),
        Spn(512, "driver's demand engine percent torque", 2, 1, 8, 1, -125, "%"),
        Spn(513, "actual engine percent torque", 3, 1, 8, 1, -125, "%"),
        Spn(190, "engine speed", 4, 1, 16, 0.125, 0, "rpm"),
        Spn(1483, "source address of controlling device", 6, 1, 8),
        Spn(1675, "engine starter mode", 7, 1, 4),
        Spn(2432, "engine demand percent torque", 8, 1, 8, 1, -125, "%"),
    ],
    61443: [  # EEC2
        _sw(558, "accelerator pedal 1 low idle switch", 1, 1),
        _sw(559, "accelerator pedal kickdown switch", 1, 3),
        Spn(91, "accelerator pedal position 1", 2, 1, 8, 0.4, 0, "%"),
        Spn(92, "engine percent load at current speed", 3, 1, 8, 1, 0, "%"),
        Spn(974, "remote accelerator pedal position", 4, 1, 8, 0.4, 0, "%"),
    ],
    61445: [  # ETC2
        Spn(524, "transmission selected gear", 1, 1, 8, 1, -125),
        Spn(526, "transmission actual gear ratio", 2, 1, 16, 0.001),
        Spn(523, "transmission current gear", 4, 1, 8, 1, -125),
    ],
    65265: [  # CCVS
        _sw(69, "two speed axle switch", 1, 1),
        _sw(70, "parking brake switch", 1, 3),
        Spn(84, "wheel-based vehicle speed", 2, 1, 16, 1 / 256, 0, "km/h"),
        _sw(595, "cruise control active", 4, 1),
        _sw(596, "cruise control enable switch", 4, 3),
        _sw(597, "brake switch", 4, 5),
        _sw(598, "clutch switch", 4, 7),
        Spn(86, "cruise control set speed", 6, 1, 8, 1, 0, "km/h"),
    ],
    65262: [  # ET1
        Spn(110, "engine coolant temperature", 1, 1, 8, 1, -40, "degC"),
        Spn(174, "engine fuel temperature", 2, 1, 8, 1, -40, "degC"),
        Spn(175, "engine oil temperature 1", 3, 1, 16, 0.03125, -273, "degC"),
        Spn(176, "turbocharger oil temperature", 5, 1, 16, 0.03125, -273, "degC"),
        Spn(52, "engine intercooler temperature", 7, 1, 8, 1, -40, "degC"),
        Spn(1134, "engine intercooler thermostat opening", 8, 1, 8, 0.4, 0, "%"),
    ],
    65263: [  # EFL/P1
        Spn(94, "engine fuel delivery pressure", 1, 1, 8, 4, 0, "kPa"),
        Spn(22, "extended crankcase blow-by pressure", 2, 1, 8, 0.05, 0, "kPa"),
        Spn(98, "engine oil level", 3, 1, 8, 0.4, 0, "%"),
        Spn(100, "engine oil pressure", 4, 1, 8, 4, 0, "kPa"),
        Spn(101, "engine crankcase pressure", 5, 1, 16, 1 / 128, -250, "kPa"),
        Spn(109, "engine coolant pressure", 7, 1, 8, 2, 0, "kPa"),
        Spn(111, "engine coolant level", 8, 1, 8, 0.4, 0, "%"),
    ],
    65253: [  # HOURS
        Spn(247, "engine total hours of operation", 1, 1, 32, 0.05, 0, "h"),
        Spn(249, "engine total revolutions", 5, 1, 32, 1000, 0, "r"),
    ],
    65266: [  # LFE
        Spn(183, "engine fuel rate", 1, 1, 16, 0.05, 0, "L/h"),
        Spn(184, "engine instantaneous fuel economy", 3, 1, 16, 1 / 512, 0, "km/L"),
        Spn(185, "engine average fuel economy", 5, 1, 16, 1 / 512, 0, "km/L"),
        Spn(51, "engine throttle valve 1 position", 7, 1, 8, 0.4, 0, "%"),
    ],
    65271: [  # VEP1
        Spn(114, "net battery current", 1, 1, 8, 1, -125, "A"),
        Spn(115, "alternator current", 2, 1, 8, 1, 0, "A"),
        Spn(167, "charging system potential (voltage)", 3, 1, 16, 0.05, 0, "V"),
        Spn(168, "battery potential / power input 1", 5, 1, 16, 0.05, 0, "V"),
        Spn(158, "keyswitch battery potential", 7, 1, 16, 0.05, 0, "V"),
    ],
    65269: [  # AMB
        Spn(108, "barometric pressure", 1, 1, 8, 0.5, 0, "kPa"),
        Spn(170, "cab interior temperature", 2, 1, 16, 0.03125, -273, "degC"),
        Spn(171, "ambient air temperature", 4, 1, 16, 0.03125, -273, "degC"),
        Spn(172, "engine air inlet temperature", 6, 1, 8, 1, -40, "degC"),
        Spn(79, "road surface temperature", 7, 1, 16, 0.03125, -273, "degC"),
    ],
    65270: [  # IC1
        Spn(81, "aftertreatment DPF intake pressure", 1, 1, 8, 0.5, 0, "kPa"),
        Spn(102, "engine intake manifold 1 pressure (boost)", 2, 1, 8, 2, 0, "kPa"),
        Spn(105, "engine intake manifold 1 temperature", 3, 1, 8, 1, -40, "degC"),
        Spn(106, "engine air inlet pressure", 4, 1, 8, 2, 0, "kPa"),
        Spn(107, "engine air filter 1 differential pressure", 5, 1, 8, 0.05, 0, "kPa"),
        Spn(173, "engine exhaust gas temperature", 6, 1, 16, 0.03125, -273, "degC"),
        Spn(112, "engine coolant filter differential pressure", 8, 1, 8, 0.5, 0, "kPa"),
    ],
    65276: [  # DD
        Spn(80, "washer fluid level", 1, 1, 8, 0.4, 0, "%"),
        Spn(96, "fuel level 1", 2, 1, 8, 0.4, 0, "%"),
        Spn(95, "engine fuel filter differential pressure", 3, 1, 8, 2, 0, "kPa"),
        Spn(99, "engine oil filter differential pressure", 4, 1, 8, 0.5, 0, "kPa"),
        Spn(169, "cargo ambient temperature", 5, 1, 16, 0.03125, -273, "degC"),
    ],
    65248: [  # VD
        Spn(244, "trip distance", 1, 1, 32, 0.125, 0, "km"),
        Spn(245, "total vehicle distance", 5, 1, 32, 0.125, 0, "km"),
    ],
    65257: [  # LFC
        Spn(182, "engine trip fuel", 1, 1, 32, 0.5, 0, "L"),
        Spn(250, "engine total fuel used", 5, 1, 32, 0.5, 0, "L"),
    ],
}
ASCII_PGNS = {65260: "VIN", 65259: "make*model*serial*unit", 65242: "software identification (fields separated by *)"}


def _raw(data: bytes, s: Spn) -> int | None:
    start = (s.byte - 1) * 8 + (s.bit - 1)
    if start + s.length > len(data) * 8:
        return None
    v = int.from_bytes(data, "little")
    return (v >> start) & ((1 << s.length) - 1)


def _validity(raw: int, length: int) -> str | None:
    """J1939-71 ranges: top values mean 'error' or 'not available'."""
    if length == 2:
        return {2: "error", 3: "not available"}.get(raw)
    if length < 8:
        return "not available" if raw == (1 << length) - 1 else None
    top = raw >> (length - 8)
    if top == 0xFF:
        return "not available"
    if top == 0xFE:
        return "error"
    if top >= 0xFB and length == 8:
        return "reserved"
    if length > 8 and top > 0xFA:
        return "reserved"
    return None


def decode_spns(pgn: int, data: bytes) -> list[dict[str, Any]]:
    out = []
    for s in SPNS.get(pgn, []):
        raw = _raw(data, s)
        item: dict[str, Any] = {"spn": s.spn, "name": s.name}
        if raw is None:
            item["value"] = None
            item["status"] = "missing (frame too short)"
        elif s.states:
            item["value"] = s.states.get(raw, raw)
        else:
            bad = _validity(raw, s.length)
            if bad:
                item["value"] = None
                item["status"] = bad
            else:
                val = raw * s.scale + s.offset
                item["value"] = round(val, 4) if isinstance(val, float) else val
                if s.unit:
                    item["unit"] = s.unit
        out.append(item)
    return out


def decode_message(pgn: int, data: bytes) -> dict[str, Any]:
    """Decode the payload of a complete J1939 message (single frame or reassembled)."""
    out: dict[str, Any] = {"pgn": pgn, "name": PGN_NAMES.get(pgn, "")}
    if pgn in (PGN_DM1, PGN_DM2):
        out["dm"] = decode_dm1(data)
    elif pgn == PGN_ADDRESS_CLAIMED:
        out["claim"] = decode_name(data)
    elif pgn == PGN_REQUEST and len(data) >= 3:
        rp = int.from_bytes(data[:3], "little")
        out["requested_pgn"] = rp
        out["requested_name"] = PGN_NAMES.get(rp, "")
    elif pgn == PGN_ACK and len(data) >= 8:
        out["ack"] = {"control": ACK_CONTROL.get(data[0], data[0]), "group_function": data[1], "address": data[4], "pgn": int.from_bytes(data[5:8], "little")}
    elif pgn in ASCII_PGNS:
        text = data.decode("latin-1").rstrip("\x00\xff")
        out["text"] = text
        out["fields"] = [f for f in text.split("*")]
    elif pgn in SPNS:
        out["spns"] = decode_spns(pgn, data)
    return out


# ---------------------------------------------------------------------- DM1
def decode_dm1(data: bytes) -> dict[str, Any]:
    """DM1/DM2 payload: 2 lamp bytes then 4-byte DTCs (SPN 19 bits, FMI 5, CM 1, OC 7)."""
    if len(data) < 2:
        raise J1939Error("DM1 payload shorter than 2 bytes")
    a, b = data[0], data[1]
    lamps = {
        "malfunction_indicator": LAMP[(a >> 6) & 3],
        "red_stop": LAMP[(a >> 4) & 3],
        "amber_warning": LAMP[(a >> 2) & 3],
        "protect": LAMP[a & 3],
    }
    flash = {"malfunction_indicator": FLASH[(b >> 6) & 3], "red_stop": FLASH[(b >> 4) & 3], "amber_warning": FLASH[(b >> 2) & 3], "protect": FLASH[b & 3]}
    dtcs = []
    for i in range(2, len(data) - 3, 4):
        d = data[i : i + 4]
        if d == b"\xff\xff\xff\xff":
            continue
        spn = d[0] | d[1] << 8 | (d[2] & 0xE0) << 11
        fmi = d[2] & 0x1F
        if spn == 0 and fmi == 0:
            continue  # "no active DTCs" placeholder
        cm = d[3] >> 7
        oc = d[3] & 0x7F
        item: dict[str, Any] = {"spn": spn, "fmi": fmi, "fmi_text": FMI.get(fmi, "reserved"), "occurrence_count": None if oc == 0x7F else oc}
        if cm:
            item["note"] = "conversion method bit set: SPN may use an older (version 1-3) byte order"
        name = next((s.name for lst in SPNS.values() for s in lst if s.spn == spn), None)
        if name:
            item["spn_name"] = name
        dtcs.append(item)
    return {"lamps": lamps, "flash": flash, "dtcs": dtcs, "active_count": len(dtcs)}


def encode_dm1(dtcs: list[tuple[int, int, int]], lamps: int = 0x00) -> bytes:
    """Build a DM1 payload from [(spn, fmi, oc)] (used by tests and simulators)."""
    out = bytearray([lamps, 0xFF])
    if not dtcs:
        out += b"\x00\x00\x00\x00\xff\xff"
    for spn, fmi, oc in dtcs:
        out += bytes([spn & 0xFF, (spn >> 8) & 0xFF, ((spn >> 11) & 0xE0) | (fmi & 0x1F), oc & 0x7F])
    return bytes(out)


# ---------------------------------------------------------------------- transport protocol
@dataclass
class _Session:
    pgn: int
    size: int
    packets: int
    source: int
    destination: int
    bam: bool
    data: bytearray = field(default_factory=bytearray)
    next_seq: int = 1
    cts_window_end: int = 0
    max_per_cts: int = 0xFF
    last: float = field(default_factory=time.monotonic)


class TpReassembler:
    """Feed every received frame (can_id, data); returns completed messages as dicts
    {pgn, source, destination, data, transport}. When `my_address` is set, RTS sessions addressed
    to it are answered with CTS / EndOfMsgAck through `send(can_id, data)`."""

    def __init__(self, my_address: int | None = None, send: Callable[[int, bytes], None] | None = None, timeout: float = 1.25):
        self.my_address = my_address
        self.send = send
        self.timeout = timeout
        self.sessions: dict[tuple[int, int], _Session] = {}
        self.aborts: list[dict[str, Any]] = []

    def _cts(self, s: _Session) -> None:
        if self.send is None or self.my_address is None:
            return
        remaining = s.packets - s.next_seq + 1
        n = min(remaining, s.max_per_cts if s.max_per_cts else 0xFF, 16)
        s.cts_window_end = s.next_seq + n - 1
        body = bytes([17, n, s.next_seq, 0xFF, 0xFF]) + s.pgn.to_bytes(3, "little")
        self.send(make_id(PGN_TP_CM, self.my_address, s.source, 7), body)

    def feed(self, can_id: int, data: bytes) -> dict[str, Any] | None:
        now = time.monotonic()
        for k in [k for k, s in self.sessions.items() if now - s.last > self.timeout]:
            del self.sessions[k]
        info = parse_id(can_id)
        pgn, sa = info["pgn"], info["source"]
        da = info.get("destination", GLOBAL)
        if pgn == PGN_TP_CM and len(data) >= 8:
            ctrl = data[0]
            tpgn = int.from_bytes(data[5:8], "little")
            if ctrl == 32:  # BAM
                self.sessions[(sa, GLOBAL)] = _Session(tpgn, int.from_bytes(data[1:3], "little"), data[3], sa, GLOBAL, True)
            elif ctrl == 16:  # RTS
                s = _Session(tpgn, int.from_bytes(data[1:3], "little"), data[3], sa, da, False, max_per_cts=data[4])
                self.sessions[(sa, da)] = s
                if da == self.my_address:
                    self._cts(s)
            elif ctrl == 255:
                self.sessions.pop((sa, da), None)
                self.aborts.append({"source": sa, "pgn": tpgn, "reason": TP_ABORT.get(data[1], data[1])})
            return None
        if pgn == PGN_TP_DT and data:
            key = (sa, da)
            s = self.sessions.get(key)
            if s is None:
                return None
            seq = data[0]
            if seq != s.next_seq:
                if seq < s.next_seq:
                    return None  # duplicate (retransmission)
                del self.sessions[key]
                self.aborts.append({"source": sa, "pgn": s.pgn, "reason": f"packet {s.next_seq} missing (got {seq})"})
                return None
            s.data.extend(data[1:8])
            s.next_seq += 1
            s.last = now
            if s.next_seq > s.packets or len(s.data) >= s.size:
                del self.sessions[key]
                if not s.bam and da == self.my_address and self.send is not None:
                    ack = bytes([19]) + s.size.to_bytes(2, "little") + bytes([s.packets, 0xFF]) + s.pgn.to_bytes(3, "little")
                    self.send(make_id(PGN_TP_CM, self.my_address, sa, 7), ack)
                return {"pgn": s.pgn, "source": sa, "destination": s.destination, "data": bytes(s.data[: s.size]), "transport": "BAM" if s.bam else "RTS/CTS"}
            if not s.bam and da == self.my_address and s.next_seq > s.cts_window_end:
                self._cts(s)
            return None
        return None


def tp_bam_frames(pgn: int, data: bytes, source: int, priority: int = 7) -> list[tuple[int, bytes]]:
    """Frames of a BAM transfer (TP.CM_BAM then TP.DT packets), for simulators and tests."""
    packets = (len(data) + 6) // 7
    out = [(make_id(PGN_TP_CM, source, GLOBAL, priority), bytes([32]) + len(data).to_bytes(2, "little") + bytes([packets, 0xFF]) + pgn.to_bytes(3, "little"))]
    for i in range(packets):
        chunk = data[i * 7 : i * 7 + 7].ljust(7, b"\xff")
        out.append((make_id(PGN_TP_DT, source, GLOBAL, priority), bytes([i + 1]) + chunk))
    return out


# ---------------------------------------------------------------------- live operations
def _frame_iter(conn: "Connection", seconds: float):
    deadline = time.monotonic() + seconds
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        for f in conn.read_frames(max_frames=200, timeout=min(remaining, 0.1)):
            yield f


def request(conn: "Connection", pgn: int, destination: int = GLOBAL, source: int = DEFAULT_TOOL_ADDRESS, timeout: float = 1.25, collect_all: bool | None = None) -> list[dict[str, Any]]:
    """Send a request (PGN 59904) for `pgn` and collect the responses (single frames, BAM or
    RTS/CTS transfers, and NACKs). collect_all: keep listening for the whole timeout (default for
    global requests) instead of returning at the first answer."""
    if collect_all is None:
        collect_all = destination == GLOBAL
    conn.flush_input()

    def tx(cid: int, d: bytes) -> None:
        conn.write(d, can_id=cid, extended=True)

    tp = TpReassembler(source, tx)
    tx(make_id(PGN_REQUEST, source, destination, 6), pgn.to_bytes(3, "little"))
    out: list[dict[str, Any]] = []
    deadline = time.monotonic() + timeout
    hard_deadline = deadline + 5.0  # a transfer in progress at `timeout` may finish
    while True:
        now = time.monotonic()
        if now > hard_deadline or (now > deadline and not tp.sessions):
            break
        frames = conn.read_frames(max_frames=1, timeout=min(0.05, max(hard_deadline - now, 0.001)))
        if not frames:
            continue
        f = frames[0]
        if not f.meta.get("extended"):
            continue
        cid = f.meta["can_id"]
        info = parse_id(cid)
        msg = tp.feed(cid, f.data)
        if msg is None and info["pgn"] == pgn and info.get("destination", GLOBAL) in (GLOBAL, source):
            msg = {"pgn": pgn, "source": info["source"], "destination": info.get("destination", GLOBAL), "data": f.data, "transport": "single frame"}
        if msg is None and info["pgn"] == PGN_ACK and len(f.data) >= 8 and int.from_bytes(f.data[5:8], "little") == pgn:
            out.append({"source": info["source"], "ack": ACK_CONTROL.get(f.data[0], f.data[0])})
            if not collect_all:
                break
            continue
        if msg is not None and msg["pgn"] == pgn:
            item = {"source": msg["source"], "source_name": ADDRESS_NAMES.get(msg["source"], ""), "transport": msg["transport"], "data": msg["data"].hex(" "), **decode_message(pgn, msg["data"])}
            out.append(item)
            if not collect_all:
                break
    return out


def address_claims(conn: "Connection", source: int = NULL_ADDRESS, timeout: float = 1.25) -> list[dict[str, Any]]:
    """Request address claimed (PGN 60928) from all nodes: every node answers with its NAME.
    Uses the null address 254 as source (allowed for this request by J1939-81) so we do not
    need to claim an address ourselves."""
    conn.flush_input()
    conn.write(PGN_ADDRESS_CLAIMED.to_bytes(3, "little"), can_id=make_id(PGN_REQUEST, source, GLOBAL, 6), extended=True)
    seen: dict[int, dict[str, Any]] = {}
    for f in _frame_iter(conn, timeout):
        if not f.meta.get("extended"):
            continue
        info = parse_id(f.meta["can_id"])
        if info["pgn"] == PGN_ADDRESS_CLAIMED and len(f.data) >= 8:
            claim = decode_name(f.data)
            claim["address"] = info["source"]
            if info["source"] == NULL_ADDRESS:
                claim["note"] = "cannot claim an address (sent from the null address)"
            elif info["source"] in ADDRESS_NAMES:
                claim["preferred_address_name"] = ADDRESS_NAMES[info["source"]]
            seen[info["source"]] = claim
    return sorted(seen.values(), key=lambda c: c["address"])


def listen(conn: "Connection", seconds: float = 5.0, max_values: int = 50) -> dict[str, Any]:
    """Passive bus summary: per source address the PGNs seen with counts and rates, the latest
    decoded SPN values, address claims, DM1 lamps/DTCs, and BAM transfers reassembled."""
    tp = TpReassembler()
    t0 = time.monotonic()
    by_sa: dict[int, dict[str, Any]] = {}
    total = 0
    std = 0
    for f in _frame_iter(conn, seconds):
        if not f.meta.get("extended"):
            std += 1
            continue
        total += 1
        cid = f.meta["can_id"]
        info = parse_id(cid)
        sa = info["source"]
        node = by_sa.setdefault(sa, {"source": sa, "source_name": ADDRESS_NAMES.get(sa, ""), "pgns": {}})
        p = node["pgns"].setdefault(info["pgn"], {"pgn": info["pgn"], "name": PGN_NAMES.get(info["pgn"], ""), "count": 0, "first": time.monotonic(), "last_data": ""})
        p["count"] += 1
        p["last_data"] = f.data.hex(" ")
        msg = tp.feed(cid, f.data)
        if msg is not None:
            node.setdefault("transfers", {})[msg["pgn"]] = {"transport": msg["transport"], "length": len(msg["data"]), **decode_message(msg["pgn"], msg["data"])}
            if msg["pgn"] == PGN_DM1:
                node["dm1"] = decode_dm1(msg["data"])
        elif info["pgn"] == PGN_ADDRESS_CLAIMED and len(f.data) >= 8:
            node["name"] = decode_name(f.data)
        elif info["pgn"] == PGN_DM1:
            node["dm1"] = decode_dm1(f.data)
        elif info["pgn"] in SPNS:
            p["values"] = [v for v in decode_spns(info["pgn"], f.data) if v.get("value") is not None][:max_values]
    span = max(time.monotonic() - t0, 1e-6)
    nodes = []
    for sa, node in sorted(by_sa.items()):
        pg = []
        for p in sorted(node["pgns"].values(), key=lambda x: x["pgn"]):
            p = dict(p)
            p.pop("first")
            p["rate_hz"] = round(p["count"] / span, 2)
            pg.append(p)
        node["pgns"] = pg
        nodes.append(node)
    out: dict[str, Any] = {"seconds": round(span, 2), "frames_29bit": total, "frames_11bit": std, "nodes": nodes}
    if tp.aborts:
        out["transport_aborts"] = tp.aborts
    if not total:
        out["hint"] = "No 29-bit frames. J1939 is usually 250 kbit/s (some newer trucks 500k). Check bitrate, CAN_H/CAN_L (9-pin Deutsch: C = CAN_H, D = CAN_L), termination, ignition."
    return out
