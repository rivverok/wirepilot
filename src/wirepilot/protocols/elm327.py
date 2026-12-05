"""ELM327 OBD-II adapters (and clones: OBDLink, vLinker, cheap Bluetooth/USB dongles).

An ELM327 is a serial device (USB-serial, Bluetooth SPP or Wi-Fi TCP port 35000) speaking AT
commands; it does the OBD protocol work itself. Commands end with CR; every answer ends with
the ">" prompt. Here the adapter is set up with echo off (ATE0), linefeeds off (ATL0), spaces
on (ATS1) and headers on (ATH1) so each reply line shows which ECU sent it; with headers on
and CAN auto-formatting, lines are raw CAN frames including the ISO-TP PCI byte, which are
reassembled with isotp.Reassembler.

Command set from the ELM Electronics ELM327 data sheet (public). Clones vary: many "v1.5"
clones implement only a v1.0-1.4 subset, and some do not support ATDPN or ATSP with all
protocols.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from . import ProtocolError
from . import isotp, obd2

if TYPE_CHECKING:
    from ..connection import Connection

PROTOCOLS = {
    "0": "automatic",
    "1": "SAE J1850 PWM (41.6 kbaud)",
    "2": "SAE J1850 VPW (10.4 kbaud)",
    "3": "ISO 9141-2 (5 baud init)",
    "4": "ISO 14230-4 KWP (5 baud init)",
    "5": "ISO 14230-4 KWP (fast init)",
    "6": "ISO 15765-4 CAN (11 bit ID, 500 kbaud)",
    "7": "ISO 15765-4 CAN (29 bit ID, 500 kbaud)",
    "8": "ISO 15765-4 CAN (11 bit ID, 250 kbaud)",
    "9": "ISO 15765-4 CAN (29 bit ID, 250 kbaud)",
    "A": "SAE J1939 CAN (29 bit ID, 250 kbaud)",
    "B": "user1 CAN (11 bit ID, 125 kbaud)",
    "C": "user2 CAN (11 bit ID, 50 kbaud)",
}
CAN_11 = {"6", "8", "B", "C"}
CAN_29 = {"7", "9", "A"}

ERRORS = {
    "NO DATA": "no ECU answered this request (PID/mode not supported, or ignition off)",
    "UNABLE TO CONNECT": "the adapter found no OBD protocol: ignition on? adapter fully seated? car may need engine running",
    "CAN ERROR": "CAN bus problem: wrong protocol/bitrate or wiring (pins 6/14)",
    "BUS ERROR": "bus fault (shorted line?)",
    "BUS INIT: ...ERROR": "K-line/KWP initialisation failed",
    "BUS INIT:...ERROR": "K-line/KWP initialisation failed",
    "BUFFER FULL": "adapter buffer overflowed (serial baud too low for the traffic)",
    "DATA ERROR": "reply had a bad checksum or format",
    "FB ERROR": "feedback error (J1850 bus problem)",
    "STOPPED": "command interrupted (a character arrived while it was running)",
    "LV RESET": "adapter reset on low voltage",
    "ACT ALERT": "adapter going to low power after inactivity",
    "?": "adapter did not understand the command",
}
INFO_LINES = ("SEARCHING...", "BUS INIT: ...OK", "BUS INIT:...OK", "BUS INIT: ...", "OK")


class Elm327Error(ProtocolError):
    pass


def command(conn: "Connection", cmd: str, timeout: float = 5.0) -> list[str]:
    """Send one command, wait for the '>' prompt, return the reply lines (echo removed)."""
    r = conn.transact((cmd.strip() + "\r").encode("ascii"), timeout=timeout, until=b">", idle=None, strip_echo=False)
    raw = r["rx"].decode("latin-1")
    if not raw.rstrip().endswith(">"):
        raise Elm327Error(
            f"no '>' prompt after {cmd!r} within {timeout} s (got {raw!r}). Check the serial port and baud rate "
            "(ELM327 USB: 38400 or 115200; many clones 38400; Bluetooth SPP ignores baud), and that this is an ELM327"
        )
    lines = [ln.strip() for ln in raw.replace("\n", "\r").replace(">", "").split("\r")]
    out = [ln for ln in lines if ln and ln.replace(" ", "").upper() != cmd.strip().replace(" ", "").upper()]
    return out


def check_errors(lines: list[str]) -> None:
    for ln in lines:
        key = ln.strip().upper()
        if key in ERRORS and key != "?":
            raise Elm327Error(f"{key}: {ERRORS[key]}")
        if key == "?":
            raise Elm327Error("?: the adapter did not understand the command (not supported by this ELM327 version/clone?)")


def init(conn: "Connection", protocol: str = "0", timeout: float = 5.0) -> dict[str, Any]:
    """Reset and configure: ATZ, ATE0, ATL0, ATS1, ATH1, ATSP<protocol>; returns version and voltage."""
    out: dict[str, Any] = {}
    reset = command(conn, "ATZ", timeout)
    out["version"] = next((ln for ln in reset if "ELM" in ln.upper()), " ".join(reset))
    for c in ("ATE0", "ATL0", "ATS1", "ATH1"):
        command(conn, c, timeout)
    lines = command(conn, f"ATSP{protocol}", timeout)
    check_errors(lines)
    out["protocol_set"] = PROTOCOLS.get(protocol.upper(), protocol)
    try:
        out["battery_voltage"] = " ".join(command(conn, "ATRV", timeout))
    except Elm327Error:
        pass
    return out


def describe_protocol(conn: "Connection", timeout: float = 2.0) -> dict[str, Any]:
    lines = command(conn, "ATDPN", timeout)
    code = (lines[0] if lines else "").strip().upper()
    auto = code.startswith("A")
    num = code[1:] if auto else code
    return {"code": num, "automatic": auto, "name": PROTOCOLS.get(num, code)}


_HEX = re.compile(r"^[0-9A-Fa-f ]+$")


def parse_frames(lines: list[str], protocol: str) -> list[tuple[str, bytes]]:
    """Split reply lines (headers on) into (sender, bytes). For CAN the bytes start with the
    ISO-TP PCI byte; for J1850/K-line they are the data without the checksum byte."""
    frames = []
    for ln in lines:
        if ln.upper() in INFO_LINES or ln.upper().startswith(("SEARCHING", "BUS INIT")):
            continue
        if not _HEX.match(ln):
            continue
        tokens = ln.split()
        if protocol in CAN_11:
            if len(tokens) > 1 and len(tokens[0]) == 3:
                head, body = tokens[0], "".join(tokens[1:])
            else:
                compact = ln.replace(" ", "")
                head, body = compact[:3], compact[3:]
            frames.append((f"0x{int(head, 16):03X}", bytes.fromhex(body)))
        elif protocol in CAN_29:
            compact = ln.replace(" ", "")
            frames.append((f"0x{int(compact[:8], 16):08X}", bytes.fromhex(compact[8:])))
        else:
            b = bytes.fromhex(ln.replace(" ", ""))
            if len(b) >= 4:
                frames.append((f"0x{b[2]:02X}", b[3:-1]))
    return frames


def assemble(frames: list[tuple[str, bytes]], protocol: str) -> list[dict[str, Any]]:
    """Messages per sender: ISO-TP reassembly on CAN, line concatenation otherwise."""
    out: list[dict[str, Any]] = []
    if protocol in CAN_11 or protocol in CAN_29:
        streams: dict[str, isotp.Reassembler] = {}
        for sender, data in frames:
            r = streams.setdefault(sender, isotp.Reassembler(padding=None))
            try:
                msg, _fc = r.feed(data)
            except isotp.IsoTpError as e:
                out.append({"ecu": sender, "error": str(e)})
                continue
            if msg is not None:
                out.append({"ecu": sender, "payload": msg})
        return out
    by: dict[str, list[bytes]] = {}
    for sender, data in frames:
        by.setdefault(sender, []).append(data)
    for sender, parts in by.items():
        for p in parts:
            out.append({"ecu": sender, "payload": p})
    return out


def obd_request(conn: "Connection", request_hex: str, protocol: str | None = None, timeout: float = 10.0) -> dict[str, Any]:
    """Send an OBD request such as '010C' and return per-ECU messages (decoded where possible)."""
    req = request_hex.replace(" ", "").upper()
    if not re.fullmatch(r"([0-9A-F]{2})+", req):
        raise ValueError("request must be hex bytes, e.g. 010C or 0902")
    lines = command(conn, req, timeout)
    check_errors(lines)
    if protocol is None or protocol == "0":
        protocol = describe_protocol(conn)["code"]
    msgs = assemble(parse_frames(lines, protocol), protocol)
    if not msgs and lines:
        # headers off or an unusual format: return the text as is
        return {"protocol": PROTOCOLS.get(protocol, protocol), "lines": lines, "note": "could not parse lines; run elm327_init (headers on, spaces on)"}
    svc = int(req[:2], 16)
    decoded = []
    for m in msgs:
        item: dict[str, Any] = {"ecu": m["ecu"]}
        if "error" in m:
            item["error"] = m["error"]
            decoded.append(item)
            continue
        p = m["payload"]
        item["payload"] = p.hex(" ")
        try:
            if p and p[0] == 0x7F:
                item["error"] = f"negative response 0x{p[2]:02X}: {obd2.NRC.get(p[2], 'unknown')}" if len(p) > 2 else "negative response"
            elif svc in (0x01, 0x02) and p[0] == svc + 0x40:
                item["values"] = obd2.parse_mode01(p)
            elif svc in (0x03, 0x07, 0x0A) and p[0] == svc + 0x40:
                item["dtcs"] = obd2.parse_dtc_response(p)
            elif svc == 0x09 and p[0] == 0x49:
                item["info"] = obd2.parse_mode09(p)
            elif svc == 0x04 and p[0] == 0x44:
                item["cleared"] = True
        except (obd2.ObdError, IndexError) as e:
            item["decode_error"] = str(e)
        decoded.append(item)
    return {"protocol": PROTOCOLS.get(protocol, protocol), "responses": decoded}
