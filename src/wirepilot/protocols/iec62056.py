"""IEC 62056-21 (formerly IEC 61107 / IEC 1107): local readout of electricity, gas, heat and
water meters through an optical probe or a 20 mA / RS-485 port.

Mode C readout (IEC 62056-21:2002, 6.4.4), as done here:
  1. 300 baud 7E1: master sends  "/?!<CR><LF>"  (or "/?<address>!<CR><LF>")
  2. meter answers identification  "/XXXZ<ident><CR><LF>"
       XXX = manufacturer flag (3 letters; a lower-case third letter means the meter
             supports a 20 ms reaction time), Z = baud rate character,
       optional "\\W" enhanced-capability sequence before the ident text.
  3. master sends ACK "0 Z 0 <CR><LF>" (0x06, protocol control '0' = normal, baud char Z,
     mode control '0' = data readout, '1' = programming mode), then both switch to the
     new baud rate (the ACK is still sent at 300 baud).
  4. meter sends the data block  STX data "!" CR LF ETX BCC
       BCC = XOR of every byte after STX up to and including ETX.
  Baud characters, mode C: '0' 300, '1' 600, '2' 1200, '3' 2400, '4' 4800, '5' 9600, '6' 19200
  (mode B uses 'A'-'I'; mode A has no baud switch).

Data lines are "address(value*unit)", for example "1.8.0(001234.567*kWh)" or with the full
OBIS form "1-0:1.8.0*255(001234.567*kWh)". Some lines carry several values in brackets.

Programming mode (mode control '1', then P1 password, R1/W1 commands with BCC) changes
meter settings and is deliberately not implemented: it needs the utility's password and
can disturb billing data. It is described here for information only.

Optical probes: the probe's IR LED and phototransistor face the meter's optical port
(magnet holds it); align the cable side as the probe maker shows. Some probes hear their
own transmission; such echo is removed here.
"""

from __future__ import annotations

import re
import time
from typing import TYPE_CHECKING, Any

from . import ProtocolError

if TYPE_CHECKING:
    from ..connection import Connection

SOH, STX, ETX, EOT, ACK, NAK = 0x01, 0x02, 0x03, 0x04, 0x06, 0x15
BAUD_C = {"0": 300, "1": 600, "2": 1200, "3": 2400, "4": 4800, "5": 9600, "6": 19200}
BAUD_B = {"A": 600, "B": 1200, "C": 2400, "D": 4800, "E": 9600, "F": 19200}
_IDENT = re.compile(rb"/([A-Za-z]{2}[A-Za-z])([0-9A-I])(\\\d)?([^\r\n]*)\r\n")
_LINE = re.compile(r"^([^()]*)((?:\([^()]*\))+)")

#: OBIS value group C (quantity), common electricity codes (IEC 62056-61 / DLMS Blue Book).
OBIS_C = {
    1: "active power import (+P)", 2: "active power export (-P)", 3: "reactive power import (+Q)", 4: "reactive power export (-Q)",
    5: "reactive Q1", 6: "reactive Q2", 7: "reactive Q3", 8: "reactive Q4", 9: "apparent power import (+S)", 10: "apparent power export (-S)",
    13: "power factor", 14: "supply frequency", 15: "active power |+P|+|-P|", 16: "active power +P - -P",
    21: "L1 active power import", 22: "L1 active power export", 31: "L1 current", 32: "L1 voltage", 33: "L1 power factor",
    41: "L2 active power import", 42: "L2 active power export", 51: "L2 current", 52: "L2 voltage", 53: "L2 power factor",
    61: "L3 active power import", 62: "L3 active power export", 71: "L3 current", 72: "L3 voltage", 73: "L3 power factor",
    91: "neutral current", 96: "electricity-related service entries", 97: "error register entries", 98: "data profiles", 99: "load profiles",
    0: "general purpose / identification",
}
#: OBIS value group D (processing).
OBIS_D = {8: "energy register (time integral 1)", 9: "time integral 2", 7: "instantaneous value", 6: "maximum demand", 2: "cumulative maximum", 4: "current average", 5: "last average", 29: "time integral 5 (energy since last reset)"}
#: Abbreviated identifiers used by many meters.
SPECIAL = {"F.F": "error register / fatal error code", "C.1.0": "meter serial number", "C.1.1": "meter serial (2)", "0.0.0": "device address", "0.0.1": "device address (2)", "0.9.1": "time (hhmmss)", "0.9.2": "date (YYMMDD)", "C.7.0": "power failure count", "0.2.0": "firmware version", "C.8.0": "total operating time", "1.8.0": "active energy import, total", "2.8.0": "active energy export, total"}


class Iec62056Error(ProtocolError):
    pass


def bcc(data: bytes) -> int:
    x = 0
    for b in data:
        x ^= b
    return x & 0x7F


def parse_identification(line: bytes) -> dict[str, Any]:
    m = _IDENT.search(line)
    if not m:
        raise Iec62056Error(f"not an identification message: {line!r} (expected /XXXZident<CR><LF>)")
    flag, z, ext, ident = m.group(1).decode(), m.group(2).decode(), m.group(3), m.group(4).decode("latin-1")
    out: dict[str, Any] = {"manufacturer": flag.upper(), "fast_reaction_20ms": flag[2].islower(), "baud_char": z, "ident": ident.strip()}
    if z in BAUD_C:
        out["mode"] = "C (or A)"
        out["max_baud"] = BAUD_C[z]
    elif z in BAUD_B:
        out["mode"] = "B"
        out["max_baud"] = BAUD_B[z]
    if ext:
        out["enhanced_capability"] = ext.decode()[1:]
    return out


def describe_obis(address: str) -> str | None:
    a = address.strip()
    if a in SPECIAL:
        return SPECIAL[a]
    m = re.match(r"^(?:(\d+)-(\d+):)?(\d+|[A-Z])\.(\d+)\.(\d+)(?:[*&](\d+))?$", a)
    if not m:
        return None
    c, d, e = m.group(3), int(m.group(4)), int(m.group(5))
    if not c.isdigit():
        return None
    ci = int(c)
    q = OBIS_C.get(ci)
    if q is None:
        return None
    if ci in (96, 97, 98, 99, 0):
        return q
    p = OBIS_D.get(d, f"processing {d}")
    t = "total" if e == 0 else f"tariff {e}"
    return f"{q}, {p}, {t}"


def parse_value(v: str) -> dict[str, Any]:
    val, _, unit = v.partition("*")
    out: dict[str, Any] = {"raw": v}
    if unit:
        out["unit"] = unit
    try:
        out["value"] = float(val) if re.fullmatch(r"[+-]?\d+(\.\d+)?", val) else val
    except ValueError:
        out["value"] = val
    return out


def parse_data_lines(text: str) -> list[dict[str, Any]]:
    """Readout lines -> [{"obis", "values": [{value, unit, raw}], "meaning"}]."""
    items = []
    for line in re.split(r"\r\n|\n|\r", text):
        line = line.strip()
        if not line or line == "!":
            continue
        m = _LINE.match(line)
        if not m:
            items.append({"line": line})
            continue
        addr = m.group(1)
        vals = re.findall(r"\(([^()]*)\)", m.group(2))
        it: dict[str, Any] = {"obis": addr, "values": [parse_value(v) for v in vals]}
        meaning = describe_obis(addr)
        if meaning:
            it["meaning"] = meaning
        items.append(it)
    return items


def parse_data_block(block: bytes) -> dict[str, Any]:
    """STX ... ETX BCC -> lines, bcc check."""
    s = block.find(bytes([STX]))
    e = block.find(bytes([ETX]), s + 1 if s >= 0 else 0)
    if s < 0 or e < 0:
        raise Iec62056Error("data block incomplete: STX or ETX missing (timeout too short for the meter's data at this baud rate?)")
    body = block[s + 1 : e]
    out: dict[str, Any] = {"bytes": len(body)}
    if e + 1 < len(block):
        out["bcc_ok"] = bcc(block[s + 1 : e + 1]) == (block[e + 1] & 0x7F)
    else:
        out["bcc_ok"] = None
    text = bytes(b & 0x7F for b in body).decode("latin-1")
    out["items"] = parse_data_lines(text)
    out["complete"] = "!" in text
    return out


def _strip_echo(rx: bytes, sent: bytes) -> bytes:
    rx = rx.lstrip(b"\x00")
    if sent and rx.startswith(sent):
        return rx[len(sent):]
    return rx


def readout(
    conn: "Connection",
    address: str = "",
    baud_switch: bool = True,
    max_baud: int = 19200,
    initial_baud: int = 300,
    wakeup: bool = False,
    timeout: float = 60.0,
    ident_timeout: float = 3.0,
) -> dict[str, Any]:
    """Mode C data readout. Returns identification, the parsed data lines and the raw block."""
    if address and not re.fullmatch(r"[0-9A-Za-z ]{1,32}", address):
        raise ValueError("device address: up to 32 characters 0-9, A-Z, a-z, space")
    t = conn.transport
    try:
        t.configure(baudrate=initial_baud, framing="7E1")
    except Exception as e:
        raise Iec62056Error(f"cannot set {initial_baud} 7E1 ({e}); IEC 62056-21 needs a serial port with an optical probe or RS-485 adapter") from e
    if wakeup:
        # Battery meters: a string of NUL characters for ~2.2 s, then a 1.5-1.7 s pause (62056-21 Annex).
        conn.write(b"\x00" * int(initial_baud / 10 * 2.2))
        time.sleep(2.2 + 1.6)
    req = f"/?{address}!\r\n".encode("ascii")
    r = conn.transact(req, timeout=ident_timeout, until=b"\n", strip_echo=False, idle=None)
    rx = _strip_echo(r["rx"], req)
    if b"/" not in rx or not rx.endswith(b"\n"):
        more = conn.read(timeout=min(ident_timeout, 1.5), until=b"\n")
        rx += more
    if b"/" not in rx:
        raise Iec62056Error(
            "no identification from the meter. Check: probe on the optical port and aligned (cable direction as the probe maker shows), "
            f"300 baud 7E1, the address ({address or 'none'}; some meters need it), and try wakeup=true for battery-powered meters. Received: {rx[:40]!r}"
        )
    ident = parse_identification(rx[rx.index(b"/") :])
    out: dict[str, Any] = {"identification": ident}
    z = ident["baud_char"]
    new_baud = initial_baud
    ack = b""
    buf = bytearray()
    if z in BAUD_B:
        # Mode B: the meter switches to the announced rate by itself and sends the data, no ACK.
        new_baud = BAUD_B[z]
        t.configure(baudrate=new_baud, framing="7E1")
        out["protocol_mode"] = "B"
    else:
        time.sleep(0.25)  # reaction time tr >= 200 ms before the master answers (20 ms when announced)
        early = conn.read(timeout=0.05)
        if bytes([STX]) in early:
            buf.extend(early)  # mode A: data follows the identification directly at 300 baud
            out["protocol_mode"] = "A"
        else:
            ack_char = "0"
            if baud_switch and z in BAUD_C:
                allowed = [k for k, v in BAUD_C.items() if v <= min(max_baud, BAUD_C[z])]
                ack_char = max(allowed) if allowed else "0"
                new_baud = BAUD_C[ack_char]
            ack = bytes([ACK]) + f"0{ack_char}0\r\n".encode("ascii")
            conn.flush_input()
            conn.write(ack)
            time.sleep(len(ack) * 10 / initial_baud + 0.02)
            if new_baud != initial_baud:
                t.configure(baudrate=new_baud, framing="7E1")
            out["protocol_mode"] = "C"
            out["ack_sent"] = ack.hex(" ")
    out["readout_baud"] = new_baud

    def done(buf: bytes) -> bool:
        i = buf.find(bytes([ETX]))
        return i >= 0 and i + 1 < len(buf)

    deadline = time.monotonic() + timeout
    last = time.monotonic()
    while time.monotonic() < deadline and not done(_strip_echo(bytes(buf), ack)):
        chunk = conn.read(timeout=0.2)
        if chunk:
            buf.extend(chunk)
            last = time.monotonic()
            if done(_strip_echo(bytes(buf), ack)):
                break
        elif buf and time.monotonic() - last > 3.0:
            break
    raw = _strip_echo(bytes(buf), ack)
    if not raw:
        raise Iec62056Error(
            f"identification received ({ident['manufacturer']} {ident['ident']}) but no data block after the ACK at {new_baud} baud. "
            "The meter may not support the baud switch: retry with baud_switch=false, or it needs a password / different mode."
        )
    out.update(parse_data_block(raw))
    out["raw_head"] = raw[:200].decode("latin-1", "replace")
    if initial_baud != new_baud:
        try:
            t.configure(baudrate=initial_baud, framing="7E1")
        except Exception:
            pass
    return out
