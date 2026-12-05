"""HART (Highway Addressable Remote Transducer) over a HART modem.

A HART modem (USB HART modems appear as a serial port) turns 1200 baud 8O1 UART data into
Bell 202 FSK on the 4-20 mA loop. The loop needs 230-1100 ohm between the supply and the
transmitter; the modem clips across that resistor or across the transmitter terminals.
Some RS-232 modems transmit only while RTS is asserted ("RTS keying").

Frame (HART data link layer, HCF_SPEC-081):
  preambles 0xFF x 5..20 | delimiter | address (1 or 5 bytes) | [expansion bytes] |
  command | byte count | [response code, field device status] (slave replies only) |
  data | checksum (XOR of delimiter .. last data byte)

Delimiter: bit 7 = long (5-byte) address; bits 6-5 = number of expansion bytes; bits 2-0 =
frame type: 2 = STX (master to slave), 6 = ACK (slave reply), 1 = BACK (burst message).
Short address byte: bit 7 = primary master, bit 6 = burst mode, bits 5-0 = polling address
(0-15 in HART 5, 0-63 in HART 6/7). Long address: 38 bits = (manufacturer id or expanded
device type high byte) & 0x3F, device type, 3-byte device id; bit 7/6 of byte 0 are the
master and burst bits. HART 5+ devices answer only command 0 (and 11) to a short frame;
everything else needs the long address, which this module learns from command 0.

Sources: HART Field Communication Protocol specs (HCF_SPEC-081 data link, HCF_SPEC-127
universal commands, HCF_SPEC-183 common tables, HCF_SPEC-307 command summary), as
described in vendor manuals and open-source stacks. The unit-code, response-code and
manufacturer tables below are partial and written from those descriptions; codes not
listed come back as numbers. Check HCF_SPEC-183 for anything safety-relevant.
"""

from __future__ import annotations

import struct
import time
from typing import TYPE_CHECKING, Any

from . import ProtocolError

if TYPE_CHECKING:
    from ..connection import Connection

STX, ACK, BACK = 0x02, 0x06, 0x01
FRAME_TYPES = {STX: "STX (master request)", ACK: "ACK (slave response)", BACK: "BACK (burst)"}
LINE_SETTINGS = {"baudrate": 1200, "framing": "8O1"}


class HartError(ProtocolError):
    pass


# ----------------------------------------------------------------------------- tables

#: HCF_SPEC-183 Table 2 (engineering units), common codes. Partial, from the published table.
UNITS: dict[int, str] = {
    1: "inH2O (68 degF)", 2: "inHg (0 degC)", 3: "ftH2O (68 degF)", 4: "mmH2O (68 degF)", 5: "mmHg (0 degC)",
    6: "psi", 7: "bar", 8: "mbar", 9: "g/cm2", 10: "kg/cm2", 11: "Pa", 12: "kPa", 13: "torr", 14: "atm",
    15: "ft3/min", 16: "gal/min", 17: "L/min", 18: "ImpGal/min", 19: "m3/h", 20: "ft/s", 21: "m/s",
    22: "gal/s", 23: "MGal/d", 24: "L/s", 25: "ML/d", 26: "ft3/s", 27: "ft3/d", 28: "m3/s", 29: "m3/d",
    30: "ImpGal/h", 31: "ImpGal/d", 32: "degC", 33: "degF", 34: "degR", 35: "K", 36: "mV", 37: "ohm",
    38: "Hz", 39: "mA", 40: "gal", 41: "L", 42: "ImpGal", 43: "m3", 44: "ft", 45: "m", 46: "bbl",
    47: "in", 48: "cm", 49: "mm", 50: "min", 51: "s", 52: "h", 53: "d", 54: "cSt", 55: "cP",
    56: "umho", 57: "%", 58: "V", 59: "pH", 60: "g", 61: "kg", 62: "t (metric)", 63: "lb",
    64: "short ton", 65: "long ton", 66: "mS/cm", 67: "uS/cm", 68: "N", 69: "N.m",
    70: "g/s", 71: "g/min", 72: "g/h", 73: "kg/s", 74: "kg/min", 75: "kg/h", 76: "kg/d",
    77: "t/min", 78: "t/h", 79: "t/d", 80: "lb/s", 81: "lb/min", 82: "lb/h", 83: "lb/d",
    90: "SGU", 91: "g/cm3", 92: "kg/m3", 93: "lb/gal", 94: "lb/ft3", 95: "g/mL", 96: "kg/L", 97: "g/L",
    101: "degBrix", 104: "degAPI", 110: "bushel", 111: "yd3", 112: "ft3", 113: "in3",
    116: "ft/min", 117: "deg/s", 118: "rev/s", 119: "rpm", 120: "m/h", 121: "Nm3/h", 122: "NL/h",
    123: "SCFM", 127: "kW", 128: "kWh", 129: "hp", 130: "ft3/h", 131: "m3/min", 132: "bbl/s",
    133: "bbl/min", 134: "bbl/h", 135: "bbl/d", 136: "gal/h", 137: "ImpGal/s", 138: "L/h", 139: "ppm",
    143: "deg", 144: "rad", 145: "inH2O (60 degF)", 163: "kohm", 169: "ppb", 237: "MPa",
    238: "inH2O (4 degC)", 239: "mmH2O (4 degC)", 250: "not used", 251: "none", 252: "unknown", 253: "special",
}

#: HCF_SPEC-183 manufacturer identification codes (8-bit), a few common ones. Unverified subset.
MANUFACTURERS: dict[int, str] = {0x11: "Endress+Hauser", 0x13: "Fisher Controls", 0x17: "Honeywell", 0x1A: "ABB", 0x26: "Rosemount", 0x2A: "Siemens", 0x37: "Yokogawa"}

#: Command response codes (byte 1 of a slave reply when bit 7 is clear). Codes 9-15 and
#: others have command-specific meanings; the text gives the most common one.
RESPONSE_CODES: dict[int, str] = {
    0: "success", 1: "undefined", 2: "invalid selection", 3: "passed parameter too large",
    4: "passed parameter too small", 5: "too few data bytes received", 6: "device-specific command error",
    7: "in write protect mode", 8: "warning: update failure / set to nearest possible value (command-specific)",
    9: "lower range value too high / applied process too high (command-specific)",
    10: "lower range value too low / applied process too low (command-specific)",
    11: "upper range value too high / in multidrop mode (command-specific)",
    12: "upper range value too low / invalid units code (command-specific)",
    13: "range values out of limits (command-specific)", 14: "warning: span too small (command-specific)",
    16: "access restricted", 17: "invalid device variable index", 18: "invalid units code",
    19: "device variable index not allowed", 28: "invalid range units code", 29: "invalid span",
    32: "busy", 33: "delayed response initiated", 34: "delayed response running", 35: "delayed response dead",
    36: "delayed response conflict", 64: "command not implemented",
}

#: Response code classes (HCF_SPEC-307): these are warnings, all other non-zero codes are errors.
WARNING_CODES = {8, 14, 24, 25, 26, 27, 30, 31, *range(96, 112)}

#: Communication error flags (byte 1 with bit 7 set: the slave received our frame damaged).
COMM_ERRORS = {0x40: "vertical parity error", 0x20: "overrun error", 0x10: "framing error", 0x08: "longitudinal parity (checksum) error", 0x02: "buffer overflow"}

#: Field device status (byte 2 of a slave reply).
DEVICE_STATUS = {
    0x80: "device malfunction",
    0x40: "configuration changed",
    0x20: "cold start",
    0x10: "more status available (read command 48)",
    0x08: "loop current fixed",
    0x04: "loop current saturated",
    0x02: "non-primary variable out of limits",
    0x01: "primary variable out of limits",
}

#: Command 48 byte 6 (extended device status, HART 6/7).
EXTENDED_STATUS = {0x01: "maintenance required", 0x02: "device variable alert", 0x04: "critical power failure", 0x08: "failure", 0x10: "out of specification", 0x20: "function check"}


def unit_name(code: int) -> str:
    return UNITS.get(code, f"unit code {code}")


# ----------------------------------------------------------------------------- packed ASCII


def unpack_ascii(data: bytes) -> str:
    """HART packed ASCII: 4 six-bit characters in 3 bytes. A 6-bit value v is ASCII v when
    bit 5 is set, else v + 0x40 (so 0x01 = 'A', 0x20 = ' ')."""
    out = []
    bits = int.from_bytes(data, "big")
    n = len(data) * 8 // 6
    for i in range(n):
        v = (bits >> (6 * (n - 1 - i))) & 0x3F
        out.append(chr(v if v & 0x20 else v | 0x40))
    return "".join(out)


def pack_ascii(text: str, nbytes: int) -> bytes:
    """Pack text (upper-cased, padded with spaces) into nbytes of HART packed ASCII."""
    n = nbytes * 8 // 6
    text = text.upper()[:n].ljust(n)
    bits = 0
    for ch in text:
        c = ord(ch)
        if not 0x20 <= c <= 0x5F:
            raise ValueError(f"character {ch!r} cannot be sent as HART packed ASCII (allowed: space .. underscore, upper case)")
        bits = (bits << 6) | (c & 0x3F)
    return bits.to_bytes(nbytes, "big")


# ----------------------------------------------------------------------------- framing


def checksum(data: bytes) -> int:
    x = 0
    for b in data:
        x ^= b
    return x


def parse_long_address(text: str | bytes) -> bytes:
    if isinstance(text, (bytes, bytearray)):
        b = bytes(text)
    else:
        b = bytes.fromhex(text.replace(" ", "").replace(":", "").replace("0x", ""))
    if len(b) != 5:
        raise ValueError(f"a HART long address is 5 bytes (10 hex digits), got {len(b)} bytes")
    return bytes([b[0] & 0x3F]) + b[1:]


def build_frame(command: int, data: bytes = b"", address: int | bytes = 0, preambles: int = 5, primary_master: bool = True, burst: bool = False, frame_type: int = STX) -> bytes:
    """Build a master request (or, with frame_type=ACK, a reply body for tests)."""
    if not 0 <= command <= 255:
        raise ValueError("HART command must be 0-255 (extended 16-bit commands use command 31)")
    master = 0x80 if primary_master else 0
    bst = 0x40 if burst else 0
    if isinstance(address, int):
        if not 0 <= address <= 63:
            raise ValueError("HART polling address must be 0-63")
        delim = frame_type
        addr = bytes([master | bst | address])
    else:
        a = parse_long_address(address)
        delim = 0x80 | frame_type
        addr = bytes([master | bst | a[0]]) + a[1:]
    body = bytes([delim]) + addr + bytes([command, len(data)]) + bytes(data)
    return b"\xff" * preambles + body + bytes([checksum(body)])


def _frame_at(buf: bytes, i: int) -> dict[str, Any] | None:
    """Parse a frame whose delimiter is at buf[i]. None when incomplete or not a frame."""
    d = buf[i]
    ftype = d & 0x07
    if ftype not in (STX, ACK, BACK) or d & 0x18:
        return None
    long_addr = bool(d & 0x80)
    nexp = (d >> 5) & 0x03
    alen = 5 if long_addr else 1
    hdr = 1 + alen + nexp + 2
    if i + hdr > len(buf):
        return None
    count = buf[i + hdr - 1]
    end = i + hdr + count + 1
    if end > len(buf):
        return None
    body = buf[i:end - 1]
    addr = buf[i + 1 : i + 1 + alen]
    out: dict[str, Any] = {
        "frame_type": FRAME_TYPES[ftype],
        "type": ftype,
        "long_address": long_addr,
        "primary_master": bool(addr[0] & 0x80),
        "burst": bool(addr[0] & 0x40),
        "address": (bytes([addr[0] & 0x3F]) + addr[1:]).hex() if long_addr else addr[0] & 0x3F,
        "command": buf[i + 1 + alen + nexp],
        "byte_count": count,
        "checksum_ok": checksum(body) == buf[end - 1],
        "end": end,
    }
    payload = buf[i + hdr : end - 1]
    if ftype in (ACK, BACK) and count >= 2:
        out["response_code"] = payload[0]
        out["device_status"] = payload[1]
        payload = payload[2:]
    out["data"] = bytes(payload)
    return out


def find_frames(buf: bytes, min_preambles: int = 2) -> list[dict[str, Any]]:
    """Every HART frame in `buf` (preambles, delimiter, valid layout). Frames with a bad
    checksum are included with checksum_ok False."""
    frames = []
    i = 0
    n = len(buf)
    while i < n:
        if buf[i] != 0xFF:
            i += 1
            continue
        j = i
        while j < n and buf[j] == 0xFF:
            j += 1
        if j - i >= min_preambles and j < n:
            f = _frame_at(buf, j)
            if f is not None:
                f["offset"] = i
                f["preambles"] = j - i
                f["raw"] = bytes(buf[i : f["end"]])
                frames.append(f)
                i = f["end"]
                continue
        i = j
    return frames


def decode_response_code(rc: int) -> dict[str, Any]:
    if rc & 0x80:
        flags = [t for bit, t in COMM_ERRORS.items() if rc & bit]
        return {"communication_error": True, "flags": flags, "text": "the device received our request damaged: " + ", ".join(flags or ["unspecified"])}
    return {"code": rc, "text": RESPONSE_CODES.get(rc, "command-specific code"), "class": "success" if rc == 0 else ("warning" if rc in WARNING_CODES else "error")}


def decode_device_status(st: int) -> list[str]:
    return [t for bit, t in DEVICE_STATUS.items() if st & bit]


# ----------------------------------------------------------------------------- command data decoders


def _f32(b: bytes) -> float | None:
    v = struct.unpack(">f", b)[0]
    return None if v != v else round(v, 6)  # NaN (0x7FA00000 "not a number") -> None


def decode_cmd0(data: bytes) -> dict[str, Any]:
    if len(data) < 12:
        raise HartError(f"command 0 reply has {len(data)} data bytes, expected at least 12")
    rev = data[4]
    out: dict[str, Any] = {
        "universal_revision": rev,
        "request_preambles": data[3],
        "device_revision": data[5],
        "software_revision": data[6],
        "hardware_revision": data[7] >> 3,
        "physical_signaling": data[7] & 0x07,
        "flags": data[8],
        "device_id": data[9:12].hex(),
        "long_address": (bytes([data[1] & 0x3F, data[2]]) + data[9:12]).hex(),
    }
    if rev >= 7:
        out["expanded_device_type"] = data[1] << 8 | data[2]
    else:
        out["manufacturer_id"] = data[1]
        out["manufacturer"] = MANUFACTURERS.get(data[1], f"id 0x{data[1]:02X} (see HCF_SPEC-183)")
        out["device_type"] = data[2]
    if len(data) >= 13:
        out["response_preambles"] = data[12]
    if len(data) >= 14:
        out["max_device_variables"] = data[13]
    if len(data) >= 16:
        out["config_change_counter"] = data[14] << 8 | data[15]
    if len(data) >= 17:
        out["extended_device_status"] = [t for bit, t in EXTENDED_STATUS.items() if data[16] & bit]
    if len(data) >= 19:
        mid = data[17] << 8 | data[18]
        out["manufacturer_id"] = mid
        out["manufacturer"] = MANUFACTURERS.get(mid, f"id 0x{mid:04X} (see HCF_SPEC-183)")
    if len(data) >= 21:
        out["private_label_distributor"] = data[19] << 8 | data[20]
    if len(data) >= 22:
        out["device_profile"] = data[21]
    return out


def decode_cmd1(data: bytes) -> dict[str, Any]:
    if len(data) < 5:
        raise HartError(f"command 1 reply has {len(data)} data bytes, expected 5")
    return {"pv": _f32(data[1:5]), "units": unit_name(data[0]), "unit_code": data[0]}


def decode_cmd2(data: bytes) -> dict[str, Any]:
    if len(data) < 8:
        raise HartError(f"command 2 reply has {len(data)} data bytes, expected 8")
    return {"loop_current_ma": _f32(data[0:4]), "percent_of_range": _f32(data[4:8])}


def decode_cmd3(data: bytes) -> dict[str, Any]:
    if len(data) < 4:
        raise HartError(f"command 3 reply has {len(data)} data bytes, expected at least 4")
    out: dict[str, Any] = {"loop_current_ma": _f32(data[0:4])}
    names = ["pv", "sv", "tv", "qv"]
    for k, i in enumerate(range(4, len(data) - 4, 5)):
        if k >= 4:
            break
        out[names[k]] = {"value": _f32(data[i + 1 : i + 5]), "units": unit_name(data[i]), "unit_code": data[i]}
    return out


def decode_cmd12(data: bytes) -> dict[str, Any]:
    return {"message": unpack_ascii(data[:24]).rstrip()}


def decode_cmd13(data: bytes) -> dict[str, Any]:
    if len(data) < 21:
        raise HartError(f"command 13 reply has {len(data)} data bytes, expected 21")
    d, m, y = data[18], data[19], data[20]
    return {"tag": unpack_ascii(data[0:6]).rstrip(), "descriptor": unpack_ascii(data[6:18]).rstrip(), "date": f"{1900 + y:04d}-{m:02d}-{d:02d}"}


def decode_cmd48(data: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {"raw": data.hex(" "), "device_specific_status": data[:6].hex(" ")}
    if len(data) > 6:
        out["extended_device_status"] = [t for bit, t in EXTENDED_STATUS.items() if data[6] & bit]
    if len(data) > 7:
        out["device_operating_mode"] = data[7]
    if len(data) > 8:
        out["standardized_status_0"] = f"0x{data[8]:02X}"
    out["note"] = "Bytes 0-5 are device-specific: decode them with the device manual. Byte layout after byte 6 follows HART 6/7."
    return out


DECODERS = {0: decode_cmd0, 1: decode_cmd1, 2: decode_cmd2, 3: decode_cmd3, 12: decode_cmd12, 13: decode_cmd13, 48: decode_cmd48}


# ----------------------------------------------------------------------------- master


def _read_frames(conn: "Connection", match, timeout: float) -> tuple[dict[str, Any] | None, bytes]:
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        chunk = conn.read(timeout=0.02, idle=0.01)
        if chunk:
            buf.extend(chunk)
            for f in find_frames(bytes(buf)):
                if match(f):
                    time.sleep(0.005)
                    return f, bytes(buf)
    return None, bytes(buf)


def transact(
    conn: "Connection",
    command: int,
    data: bytes = b"",
    address: int | bytes | str = 0,
    preambles: int = 5,
    timeout: float = 1.0,
    primary_master: bool = True,
    rts_keying: bool = False,
    retries: int = 1,
    raise_on_error: bool = True,
) -> dict[str, Any]:
    """Send one HART request and return the decoded slave reply."""
    if isinstance(address, str):
        address = parse_long_address(address)
    frame = build_frame(command, data, address, preambles, primary_master)
    want_addr = address if isinstance(address, int) else parse_long_address(address).hex()

    def match(f: dict[str, Any]) -> bool:
        return f["type"] == ACK and f["command"] == command and f["address"] == want_addr and f["checksum_ok"]

    last_rx = b""
    bad_checksum = False
    for _attempt in range(retries + 1):
        if rts_keying:
            conn.flush_input()
            conn.transport.control(rts=True)
            time.sleep(0.005)
            conn.write(frame)
            time.sleep(len(frame) * 11 / 1200 + 0.002)
            conn.transport.control(rts=False)
            f, last_rx = _read_frames(conn, match, timeout)
        else:
            r = conn.transact(frame, timeout=timeout, complete=lambda b: any(match(x) for x in find_frames(b)), strip_echo=False, idle=None)
            last_rx = r["rx"]
            found = [x for x in find_frames(last_rx) if match(x)]
            f = found[0] if found else None
        if f is not None:
            break
        if any(x["type"] == ACK and not x["checksum_ok"] for x in find_frames(last_rx)):
            bad_checksum = True
    else:
        where = f"polling address {address}" if isinstance(address, int) else f"long address {want_addr}"
        if bad_checksum:
            raise HartError(f"HART reply from {where} had a bad checksum on every try: noise on the loop or wrong framing (HART is 1200 baud 8O1). Check the modem connection and loop resistance.")
        hint = (
            f"no HART reply to command {command} at {where}. Check: line 1200 baud 8O1; a 230-1100 ohm loop resistance between the supply and the transmitter; "
            "the modem clipped across that resistor or the transmitter terminals; the transmitter is powered (loop current flowing); the polling address "
            "(multidrop devices use 1-15 and fixed 4 mA); RS-232 modems may need rts_keying=true."
        )
        if last_rx:
            hint += f" Received {len(last_rx)} byte(s) that were not a matching reply: {last_rx[:40].hex(' ')}"
        raise HartError(hint)
    rc = decode_response_code(f["response_code"])
    out: dict[str, Any] = {
        "command": command,
        "address": f["address"],
        "response_code": rc,
        "device_status": decode_device_status(f["device_status"]),
        "data_hex": f["data"].hex(" "),
        "request_hex": frame.hex(" "),
        "reply_hex": f["raw"].hex(" "),
    }
    if rc.get("communication_error"):
        if raise_on_error:
            raise HartError(rc["text"] + ". Usually the serial framing is wrong (HART needs 8O1) or the loop is noisy.")
        return out
    if rc["class"] == "error":
        if raise_on_error:
            raise HartError(f"device answered command {command} with response code {rc['code']} ({rc['text']})")
        return out
    dec = DECODERS.get(command)
    if dec and f["data"]:
        out["decoded"] = dec(f["data"])
    return out


def identify(conn: "Connection", address: int = 0, **kw: Any) -> dict[str, Any]:
    """Command 0 by polling address (short frame)."""
    r = transact(conn, 0, b"", address, **kw)
    if "decoded" not in r:
        raise HartError("command 0 reply carried no identity data")
    return r


def scan(conn: "Connection", first: int = 0, last: int = 15, timeout: float = 0.8, retries: int = 0, **kw: Any) -> list[dict[str, Any]]:
    found = []
    for a in range(first, last + 1):
        try:
            r = identify(conn, a, timeout=timeout, retries=retries, **kw)
        except HartError:
            continue
        found.append({"polling_address": a, **r["decoded"], "device_status": r["device_status"]})
    return found
