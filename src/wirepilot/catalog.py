"""The table of contents the AI uses to find tools without loading all of them.

MCP clients are shown only ENTRY_TOOLS. Everything else is reached in small steps:

  find_tools("read engine fault codes")   -> a few matching tools, one line each
  tool_index()                            -> areas (about 1.5 KB)
  tool_index("vehicles") / ("obd")        -> that area's or family's tools, one line each
  describe_tools(["j1939_read_dm1"])      -> parameters of only the named tools
  run_tool("j1939_read_dm1", {...})

Every tool belongs to exactly one family and every family to exactly one area (checked by
tests). A tool's family is its name prefix (obd_read -> obd) unless FAMILY_OF says otherwise.
"""

from __future__ import annotations

import re
from typing import Any, Callable

# Listed directly to MCP clients. Keep this short: each listed tool costs context in every session.
ENTRY_TOOLS = [
    "list_ports",
    "list_connections",
    "open_serial",
    "open_tcp",
    "open_udp",
    "open_can",
    "close_connection",
    "transact",
    "library_search",
    "hookup_guide",
    "find_tools",
    "tool_index",
    "describe_tools",
    "run_tool",
]

# Tools whose family is not their name prefix.
FAMILY_OF = {
    **dict.fromkeys(["list_ports", "list_connections", "open_serial", "open_tcp", "open_udp", "open_can", "open_sim", "close_connection", "configure_serial", "control_lines"], "connect"),
    **dict.fromkeys(["send", "read", "transact", "traffic_log", "note", "save_capture"], "terminal"),
    **dict.fromkeys(["library_search", "library_get", "hookup_guide"], "library"),
    **dict.fromkeys(["find_tools", "tool_index", "describe_tools", "run_tool"], "catalog"),
    **dict.fromkeys(["autobaud", "loopback_test", "tcp_probe", "enip_discover", "plc_identify"], "find"),
    **dict.fromkeys(["analyze_traffic", "analyze_data", "checksum_compute", "checksum_identify", "decode_registers"], "analyze"),
    "analyze_can": "can",
    "ymodem_send": "xmodem",
    "ymodem_receive": "xmodem",
    "uss_transact": "uss",
}

FAMILIES = {
    "connect": "Find ports; open, change and close serial, TCP, UDP, CAN and simulated connections",
    "terminal": "Raw send/read/transact, traffic log, markers, save captures",
    "library": "Device, adapter and protocol library; hookup guides with ready-made commands",
    "catalog": "This table of contents: find_tools, tool_index, describe_tools, run_tool",
    "find": "Find settings and devices: autobaud, loopback test, TCP service probe, EtherNet/IP and PLC discovery",
    "analyze": "Analyse traffic or pasted bytes, find/compute checksums, decode registers",
    "modbus": "Modbus RTU/ASCII/TCP: line scan, unit scan, read, write, device id, raw PDU",
    "can": "Raw CAN: send, read, bus summary, guess the protocol of a frame",
    "canopen": "CANopen: node scan, identity, SDO read/write, NMT, LSS, PDO mapping, EDS files",
    "devicenet": "DeviceNet: node scan, identity, attributes, MAC check",
    "isotp": "ISO-TP (ISO 15765-2) transport over CAN: send, receive, request, decode",
    "n2k": "NMEA 2000 marine networks: listen, request PGNs, decode",
    "obd": "OBD-II on CAN: find ECUs, live data, trouble codes, VIN, clear codes",
    "uds": "UDS (ISO 14229) diagnostics: sessions, DIDs, DTCs, security access, ECU reset",
    "j1939": "SAE J1939 trucks and engines: listen, fault codes (DM1), address claims, requests",
    "j1708": "J1708/J1587 older heavy-truck serial link: listen, request, decode",
    "elm327": "ELM327 OBD adapters over serial/Bluetooth: init, OBD requests, trouble codes",
    "lin": "LIN bus: sniff, act as master, diagnostics, decode",
    "cip": "CIP over EtherNet/IP: identity, attributes, backplane scan, raw requests",
    "enip": "EtherNet/IP encapsulation: ListIdentity, ListServices, sessions",
    "logix": "ControlLogix/CompactLogix/Micro800 tags: list, read, write",
    "pccc": "MicroLogix/SLC 500/PLC-5 data table (PCCC) over Ethernet or DF1",
    "df1": "Allen-Bradley DF1 serial link setup and echo test",
    "drive": "PowerFlex drive parameters over EtherNet/IP",
    "s7": "Siemens S7-300/400/1200/1500 (S7comm): identify, connect, read, write, CPU state",
    "fins": "Omron FINS over UDP/TCP: identify, read, write PLC memory",
    "hostlink": "Omron Host Link serial (C-mode and FINS): status, read, write, mode",
    "mc": "Mitsubishi MC protocol / SLMP (Q, L, iQ-R, iQ-F, FX3U-ENET): identify, read, write",
    "fx": "Mitsubishi FX programming port and computer link (serial): read, write, force",
    "ads": "Beckhoff TwinCAT ADS: identify, setup, read/write symbols and raw memory",
    "ppi": "Siemens S7-200 PPI (serial): station scan, read memory",
    "s3964r": "Siemens 3964R / RK512 serial procedure",
    "plc": "Try every Ethernet PLC protocol against an IP address",
    "opcua": "OPC UA servers: endpoints, sessions, browse, read, write",
    "uss": "Siemens USS drive protocol (MICROMASTER, SINAMICS V20/G120)",
    "danfoss": "Danfoss VLT/FC drive protocol: parameters, control word",
    "mitsu": "Mitsubishi inverter protocol (FR-E700/E800, FR-D700, FR-A800)",
    "dnp3": "DNP3 outstations: link status, scan, integrity poll, reads, controls, time sync",
    "iec101": "IEC 60870-5-101 serial telecontrol: link init, interrogation, polls, commands",
    "iec103": "IEC 60870-5-103 protection relays: interrogation",
    "iec104": "IEC 60870-5-104 over TCP: start, interrogation, listen, commands",
    "bacnet": "BACnet/IP: Who-Is discovery, device info, object lists, read/write properties",
    "mstp": "BACnet MS/TP RS-485 trunks: passive listen, decode",
    "knx": "KNXnet/IP: find and describe KNX IP interfaces",
    "snmp": "SNMP: identify, get, walk, set (switches, UPS cards, network gear)",
    "scpi": "SCPI instruments (*IDN?, MEAS?...) over serial or TCP",
    "gpib": "GPIB through Prologix/AR488 controllers: setup, scan, query",
    "hart": "HART field transmitters through a HART modem: scan, identity, variables, status",
    "mbus": "Wired M-Bus meters: scan, select, read, decode",
    "iec62056": "IEC 62056-21 optical meter readout (electricity, heat, gas)",
    "sdi12": "SDI-12 environmental sensors: scan, identify, measure",
    "dmx": "DMX512 lighting: set channels, blackout",
    "telnet": "Telnet consoles and serial device servers",
    "xmodem": "XMODEM/YMODEM file transfer (firmware, configs)",
    "i2c": "I2C bus (Raspberry Pi): scan, read, write",
    "spi": "SPI (Raspberry Pi): full-duplex transfer",
}

AREAS = [
    ("basics", "Connections, raw terminal I/O, device library, this catalog", ["connect", "terminal", "library", "catalog"]),
    ("troubleshooting", "Find unknown settings and devices, analyse traffic and checksums", ["find", "analyze"]),
    ("modbus", "Modbus RTU/ASCII/TCP", ["modbus"]),
    ("can", "CAN bus, CANopen, DeviceNet, ISO-TP, NMEA 2000", ["can", "canopen", "devicenet", "isotp", "n2k"]),
    ("vehicles", "Cars, trucks, engines: OBD-II, UDS, J1939, J1708, ELM327, LIN", ["obd", "uds", "j1939", "j1708", "elm327", "lin"]),
    ("rockwell", "Allen-Bradley / Rockwell: EtherNet/IP, CIP, Logix tags, PCCC, DF1, PowerFlex", ["cip", "enip", "logix", "pccc", "df1", "drive"]),
    ("plcs", "Siemens, Omron, Mitsubishi, Beckhoff PLCs; OPC UA", ["plc", "s7", "ppi", "s3964r", "fins", "hostlink", "mc", "fx", "ads", "opcua"]),
    ("drives", "Drive protocols: Siemens USS, Danfoss FC, Mitsubishi inverter (PowerFlex: see rockwell, others: modbus)", ["uss", "danfoss", "mitsu"]),
    ("scada", "Utility telecontrol: DNP3, IEC 60870-5-101/103/104", ["dnp3", "iec101", "iec103", "iec104"]),
    ("building_it", "Building automation and IT gear: BACnet, MS/TP, KNX, SNMP", ["bacnet", "mstp", "knx", "snmp"]),
    ("instruments", "Test instruments, transmitters, meters, sensors, lighting", ["scpi", "gpib", "hart", "mbus", "iec62056", "sdi12", "dmx"]),
    ("consoles_files", "Telnet consoles, XMODEM/YMODEM transfers", ["telnet", "xmodem"]),
    ("boards", "Raspberry Pi I2C and SPI", ["i2c", "spi"]),
]

# Words people use that the docstrings may not.
SYNONYMS = {
    "fault": ["dtc", "dm1", "trouble", "error", "alarm"],
    "faults": ["dtc", "dm1", "trouble", "error", "alarm"],
    "error": ["fault", "dtc", "err"],
    "code": ["dtc"],
    "codes": ["dtc"],
    "vfd": ["drive", "inverter"],
    "inverter": ["drive"],
    "drive": ["inverter"],
    "find": ["scan", "discover", "detect", "identify", "probe"],
    "discover": ["scan", "find", "who"],
    "scan": ["find", "discover"],
    "baud": ["autobaud", "baudrate", "line"],
    "speed": ["rpm", "frequency"],
    "tag": ["tags", "symbol", "variable"],
    "variable": ["symbol", "tag"],
    "identify": ["identity", "idn", "info", "model"],
    "who": ["identify", "identity"],
    "truck": ["j1939", "j1708"],
    "engine": ["j1939", "ecu"],
    "car": ["obd", "uds"],
    "vehicle": ["obd", "j1939"],
    "boat": ["n2k", "nmea"],
    "marine": ["n2k", "nmea"],
    "meter": ["mbus", "iec62056", "energy"],
    "plc": ["controller", "cpu"],
    "allen": ["rockwell", "logix", "cip"],
    "bradley": ["rockwell", "logix", "cip"],
    "siemens": ["s7", "uss", "ppi"],
    "omron": ["fins", "hostlink"],
    "mitsubishi": ["mc", "fx", "mitsu"],
    "beckhoff": ["ads", "twincat"],
    "listen": ["sniff", "passive", "monitor"],
    "sniff": ["listen", "passive"],
    "write": ["set"],
    "set": ["write"],
    "cable": ["loopback", "wiring"],
}

STOP = {"a", "an", "the", "to", "of", "on", "in", "for", "and", "or", "my", "i", "how", "do", "can", "with", "from", "what", "is", "it", "this", "that", "me", "get", "all", "any"}


def family_of(name: str) -> str:
    return FAMILY_OF.get(name) or name.split("_", 1)[0]


def area_of_family() -> dict[str, str]:
    return {f: a for a, _about, fams in AREAS for f in fams}


def one_line(doc: str | None, limit: int = 120) -> str:
    """First sentence of a docstring, cut to `limit` characters."""
    text = " ".join((doc or "").split())
    m = re.search(r"(?<=[a-z0-9)\]])\.(\s|$)", text)
    if m and m.start() < limit:
        return text[: m.start() + 1]
    return text if len(text) <= limit else text[: limit - 3].rsplit(" ", 1)[0] + "..."


def index(tools: dict[str, Callable[..., Any]], section: str | None = None) -> dict[str, Any]:
    by_family: dict[str, list[str]] = {}
    for n in sorted(tools):
        by_family.setdefault(family_of(n), []).append(n)
    if not section:
        return {
            "areas": [
                {"area": a, "about": about, "families": [f for f in fams if f in by_family], "tools": sum(len(by_family.get(f, [])) for f in fams)}
                for a, about, fams in AREAS
            ],
            "next": "tool_index('<area or family>') lists its tools; find_tools('<what you want to do>') searches; describe_tools([names]) gives parameters; run_tool calls one.",
        }
    s = section.strip().lower()
    areas = {a: fams for a, _about, fams in AREAS}
    if s in areas:
        fams = areas[s]
    elif s in by_family:
        fams = [s]
    else:
        raise KeyError(f"no area or family {section!r}. Areas: {', '.join(areas)}. Families: {', '.join(sorted(by_family))}")
    return {
        "families": [
            {"family": f, "about": FAMILIES.get(f, ""), "tools": {n: one_line(tools[n].__doc__) for n in by_family.get(f, [])}}
            for f in fams
            if f in by_family
        ],
        "next": "describe_tools([names]) for parameters, then run_tool(name, arguments).",
    }


def _words(text: str) -> list[str]:
    return [w for w in re.split(r"[^a-z0-9]+", text.lower()) if w]


def find(tools: dict[str, Callable[..., Any]], query: str, limit: int = 8) -> list[dict[str, str]]:
    """Rank tools by how well their name, family and docstring match the query words."""
    q = [w for w in _words(query) if w not in STOP]
    if not q:
        return []
    expanded = [(w, 1.0) for w in q] + [(s, 0.6) for w in q for s in SYNONYMS.get(w, [])]
    scored = []
    for name, fn in tools.items():
        fam = family_of(name)
        if fam == "catalog":
            continue
        name_words = set(_words(name))
        fam_words = set(_words(fam + " " + FAMILIES.get(fam, "")))
        doc_words = _words(fn.__doc__ or "")
        doc_set = set(doc_words)
        score = 0.0
        hit_terms = set()
        for w, weight in expanded:
            s = 0.0
            if w in name_words:
                s = 4
            elif w in fam_words:
                s = 2.5
            elif w in doc_set:
                s = 1.5
            elif len(w) >= 4 and any(d.startswith(w) or (len(d) >= 4 and w.startswith(d)) for d in name_words | doc_set):
                s = 0.8
            if s:
                score += s * weight
                hit_terms.add(w)
        if score:
            # favour tools that match more of the distinct query words
            coverage = sum(1 for w in q if w in hit_terms or any(s in hit_terms for s in SYNONYMS.get(w, [])))
            scored.append((score * (0.5 + coverage / len(q)), name))
    scored.sort(key=lambda x: (-x[0], x[1]))
    return [{"name": n, "family": family_of(n), "summary": one_line(tools[n].__doc__)} for _s, n in scored[:limit]]
