"""Wired M-Bus (EN 13757-2 link layer, EN 13757-3 application layer), master side.

Hardware: an M-Bus level converter / master (USB or RS-232) that powers the bus (~36 V) and
turns it into UART data. Meters usually run at 2400 baud 8E1 (300 baud is the factory
default of some; 9600 on a few). One request, one reply, half duplex.

Telegrams:
  single character  0xE5 (ACK)
  short frame       0x10 C A CS 0x16                 (SND_NKE, REQ_UD2)
  control frame     0x68 0x03 0x03 0x68 C A CI CS 0x16
  long frame        0x68 L L 0x68 C A CI data CS 0x16  (L = bytes from C to the end of data)
  CS = sum of C .. last data byte, modulo 256.

C field: SND_NKE 0x40 (link reset), REQ_UD2 0x5B/0x7B (class 2 data, FCB toggles),
REQ_UD1 0x5A/0x7A, SND_UD 0x53/0x73, RSP_UD 0x08 (0x18/0x28/0x38 with ACD/DFC bits).
Addresses: 0 unconfigured, 1-250 primary, 253 (0xFD) secondary addressing (after select),
254 broadcast with reply (only one meter on the bus!), 255 broadcast without reply.

Secondary addressing: SND_UD to 0xFD with CI 0x52 and 8 bytes: identification number
(BCD, LSB first), manufacturer (2 bytes), version, medium; 0xF nibbles / 0xFF bytes are
wildcards. A selected meter answers E5; then REQ_UD2 to 0xFD reads it.

RSP_UD with CI 0x72 (variable data, long header): id (4 BCD), manufacturer (2), version,
medium, access number, status, signature (2), then data records: DIF [DIFE..] VIF
[VIFE..] data. CI 0x78 has no header, 0x7A a short header (access no, status, signature).

Example frame (m-bus.com documentation, "RSP_UD with variable data structure"):
68 1F 1F 68 08 02 72 78 56 34 12 24 40 01 07 55 00 00 00 03 13 15 31 00 DA 02 3B 13 01
8B 60 04 37 18 02 18 16 -> meter 12345678, manufacturer PAD, water, 12.565 m3 ...

The VIF tables below cover the primary VIF codes and a few extension codes; anything
else is reported as raw hex with the VIF code. Manufacturer-specific data (DIF 0x0F)
is returned as hex.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from . import ProtocolError

if TYPE_CHECKING:
    from ..connection import Connection

ACK = 0xE5
SND_NKE, REQ_UD2, REQ_UD2_FCB, SND_UD, RSP_UD = 0x40, 0x5B, 0x7B, 0x53, 0x08
SECONDARY = 0xFD

MEDIUM = {
    0x00: "other", 0x01: "oil", 0x02: "electricity", 0x03: "gas", 0x04: "heat (outlet)", 0x05: "steam",
    0x06: "warm water (30-90 degC)", 0x07: "water", 0x08: "heat cost allocator", 0x09: "compressed air",
    0x0A: "cooling (outlet)", 0x0B: "cooling (inlet)", 0x0C: "heat (inlet)", 0x0D: "heat / cooling",
    0x0E: "bus / system component", 0x0F: "unknown", 0x15: "hot water (>= 90 degC)", 0x16: "cold water",
    0x17: "dual register water", 0x18: "pressure", 0x19: "A/D converter",
}
FUNCTION = {0: "instantaneous", 1: "maximum", 2: "minimum", 3: "during error state"}
TIME_UNITS = {0: "s", 1: "min", 2: "h", 3: "d"}


class MbusError(ProtocolError):
    pass


# ----------------------------------------------------------------------------- frames


def short_frame(c: int, a: int) -> bytes:
    return bytes([0x10, c, a, (c + a) & 0xFF, 0x16])


def long_frame(c: int, a: int, ci: int, data: bytes = b"") -> bytes:
    body = bytes([c, a, ci]) + bytes(data)
    return bytes([0x68, len(body), len(body), 0x68]) + body + bytes([sum(body) & 0xFF, 0x16])


def select_frame(secondary_id: str, manufacturer: int = 0xFFFF, version: int = 0xFF, medium: int = 0xFF) -> bytes:
    """SND_UD to 0xFD, CI 0x52. secondary_id: 8 digits, 'F' or '*' for wildcard digits."""
    sid = secondary_id.upper().replace("*", "F")
    if len(sid) != 8 or any(ch not in "0123456789F" for ch in sid):
        raise ValueError("secondary id is 8 digits (0-9, F or * as wildcard), e.g. 12345678 or 1234FFFF")
    idb = bytes.fromhex(sid)[::-1]
    return long_frame(SND_UD, SECONDARY, 0x52, idb + manufacturer.to_bytes(2, "little") + bytes([version, medium]))


def parse_telegram(buf: bytes) -> tuple[dict[str, Any] | None, int]:
    """Parse the first telegram at buf[0]. Returns (telegram or None if incomplete/invalid, length used)."""
    if not buf:
        return None, 0
    if buf[0] == ACK:
        return {"type": "ack"}, 1
    if buf[0] == 0x10:
        if len(buf) < 5:
            return None, 0
        ok = buf[4] == 0x16 and (buf[1] + buf[2]) & 0xFF == buf[3]
        return ({"type": "short", "c": buf[1], "a": buf[2], "checksum_ok": ok} if buf[4] == 0x16 else None), 5
    if buf[0] == 0x68:
        if len(buf) < 4:
            return None, 0
        n = buf[1]
        if buf[2] != n or buf[3] != 0x68 or n < 3:
            return None, 1
        end = 4 + n + 2
        if len(buf) < end:
            return None, 0
        body = buf[4 : 4 + n]
        ok = sum(body) & 0xFF == buf[4 + n] and buf[end - 1] == 0x16
        return {"type": "long" if n > 3 else "control", "c": body[0], "a": body[1], "ci": body[2], "data": bytes(body[3:]), "checksum_ok": ok, "raw": bytes(buf[:end])}, end
    return None, 1


def find_telegrams(buf: bytes) -> list[dict[str, Any]]:
    """All valid long/short telegrams in a captured stream (E5 bytes are not counted here)."""
    out = []
    i = 0
    while i < len(buf):
        if buf[i] in (0x10, 0x68):
            t, n = parse_telegram(buf[i:])
            if t is not None and t.get("checksum_ok"):
                t["offset"] = i
                out.append(t)
                i += n
                continue
        i += 1
    return out


# ----------------------------------------------------------------------------- data decoding


def manufacturer_code(m: int) -> str:
    """EN 62056-21 / FLAG association 3-letter code from the 16-bit M-Bus field."""
    return "".join(chr(((m >> s) & 0x1F) + 64) for s in (10, 5, 0))


def manufacturer_number(code: str) -> int:
    code = code.upper()
    if len(code) != 3 or not code.isalpha():
        raise ValueError("manufacturer code is 3 letters")
    return ((ord(code[0]) - 64) << 10) | ((ord(code[1]) - 64) << 5) | (ord(code[2]) - 64)


def bcd_to_int(b: bytes) -> int | str:
    """BCD, least significant byte first. 0xF in the top nibble means negative (EN 13757-3 Annex B);
    other non-decimal nibbles give the raw hex (often an error marker such as AAAA)."""
    digits = b[::-1].hex().upper()
    neg = False
    if digits and digits[0] == "F":
        neg = True
        digits = digits[1:]
    if not digits.isdigit():
        return "0x" + b[::-1].hex().upper()
    v = int(digits or "0")
    return -v if neg else v


def decode_date_g(b: bytes) -> str:
    day = b[0] & 0x1F
    month = b[1] & 0x0F
    year = ((b[0] & 0xE0) >> 5) | ((b[1] & 0xF0) >> 1)
    return f"{2000 + year:04d}-{month:02d}-{day:02d}"


def decode_datetime_f(b: bytes) -> str:
    minute = b[0] & 0x3F
    hour = b[1] & 0x1F
    day = b[2] & 0x1F
    month = b[3] & 0x0F
    year = ((b[2] & 0xE0) >> 5) | ((b[3] & 0xF0) >> 1)
    s = f"{2000 + year:04d}-{month:02d}-{day:02d} {hour:02d}:{minute:02d}"
    return s + (" (invalid flag set)" if b[0] & 0x80 else "")


def vif_info(vif: int) -> dict[str, Any]:
    """Primary VIF (without the extension bit) -> quantity, unit, multiplier exponent."""
    v = vif & 0x7F
    n3, n2 = v & 0x07, v & 0x03
    if v <= 0x07:
        return {"quantity": "energy", "unit": "Wh", "exp": n3 - 3}
    if v <= 0x0F:
        return {"quantity": "energy", "unit": "J", "exp": n3}
    if v <= 0x17:
        return {"quantity": "volume", "unit": "m3", "exp": n3 - 6}
    if v <= 0x1F:
        return {"quantity": "mass", "unit": "kg", "exp": n3 - 3}
    if v <= 0x23:
        return {"quantity": "on time", "unit": TIME_UNITS[n2], "exp": 0}
    if v <= 0x27:
        return {"quantity": "operating time", "unit": TIME_UNITS[n2], "exp": 0}
    if v <= 0x2F:
        return {"quantity": "power", "unit": "W", "exp": n3 - 3}
    if v <= 0x37:
        return {"quantity": "power", "unit": "J/h", "exp": n3}
    if v <= 0x3F:
        return {"quantity": "volume flow", "unit": "m3/h", "exp": n3 - 6}
    if v <= 0x47:
        return {"quantity": "volume flow", "unit": "m3/min", "exp": n3 - 7}
    if v <= 0x4F:
        return {"quantity": "volume flow", "unit": "m3/s", "exp": n3 - 9}
    if v <= 0x57:
        return {"quantity": "mass flow", "unit": "kg/h", "exp": n3 - 3}
    if v <= 0x5B:
        return {"quantity": "flow temperature", "unit": "degC", "exp": n2 - 3}
    if v <= 0x5F:
        return {"quantity": "return temperature", "unit": "degC", "exp": n2 - 3}
    if v <= 0x63:
        return {"quantity": "temperature difference", "unit": "K", "exp": n2 - 3}
    if v <= 0x67:
        return {"quantity": "external temperature", "unit": "degC", "exp": n2 - 3}
    if v <= 0x6B:
        return {"quantity": "pressure", "unit": "bar", "exp": n2 - 3}
    if v == 0x6C:
        return {"quantity": "date", "type": "G"}
    if v == 0x6D:
        return {"quantity": "date and time", "type": "F"}
    if v == 0x6E:
        return {"quantity": "units for heat cost allocator", "unit": "", "exp": 0}
    if 0x70 <= v <= 0x73:
        return {"quantity": "averaging duration", "unit": TIME_UNITS[n2], "exp": 0}
    if 0x74 <= v <= 0x77:
        return {"quantity": "actuality duration", "unit": TIME_UNITS[n2], "exp": 0}
    if v == 0x78:
        return {"quantity": "fabrication number", "unit": "", "exp": 0}
    if v == 0x79:
        return {"quantity": "enhanced identification", "unit": "", "exp": 0}
    if v == 0x7A:
        return {"quantity": "bus address", "unit": "", "exp": 0}
    if v == 0x7C:
        return {"quantity": "plain text unit", "unit": "", "exp": 0}
    if v == 0x7E:
        return {"quantity": "any VIF", "unit": "", "exp": 0}
    if v == 0x7F:
        return {"quantity": "manufacturer specific", "unit": "", "exp": 0}
    return {"quantity": f"reserved VIF 0x{v:02X}", "unit": "", "exp": 0}


def vif_fd(code: int) -> dict[str, Any]:
    """Extension table after VIF 0xFD (EN 13757-3 Table 14), partial."""
    v = code & 0x7F
    names = {0x08: "access number", 0x09: "medium", 0x0A: "manufacturer", 0x0B: "parameter set id", 0x0C: "model / version", 0x0D: "hardware version", 0x0E: "firmware version", 0x0F: "software version", 0x10: "customer location", 0x11: "customer", 0x16: "password", 0x17: "error flags", 0x1A: "digital output", 0x1B: "digital input", 0x1C: "baud rate", 0x1D: "response delay time", 0x1E: "retry"}
    if v in names:
        return {"quantity": names[v], "unit": "", "exp": 0}
    if 0x40 <= v <= 0x4F:
        return {"quantity": "voltage", "unit": "V", "exp": (v & 0x0F) - 9}
    if 0x50 <= v <= 0x5F:
        return {"quantity": "current", "unit": "A", "exp": (v & 0x0F) - 12}
    return {"quantity": f"FD extension 0x{v:02X}", "unit": "", "exp": 0}


def vif_fb(code: int) -> dict[str, Any]:
    """Extension table after VIF 0xFB (EN 13757-3 Table 12), partial."""
    v = code & 0x7F
    if v in (0x00, 0x01):
        return {"quantity": "energy", "unit": "MWh", "exp": (v & 1) - 1}
    if v in (0x08, 0x09):
        return {"quantity": "energy", "unit": "GJ", "exp": (v & 1) - 1}
    if v in (0x10, 0x11):
        return {"quantity": "volume", "unit": "m3", "exp": (v & 1) + 2}
    if v in (0x18, 0x19):
        return {"quantity": "mass", "unit": "t", "exp": (v & 1) + 2}
    return {"quantity": f"FB extension 0x{v:02X}", "unit": "", "exp": 0}


DATA_LEN = {0x0: 0, 0x1: 1, 0x2: 2, 0x3: 3, 0x4: 4, 0x5: 4, 0x6: 6, 0x7: 8, 0x8: 0, 0x9: 1, 0xA: 2, 0xB: 3, 0xC: 4, 0xE: 6}


def decode_records(data: bytes) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Variable data records -> list of records, plus flags (more_records, manufacturer_data)."""
    recs: list[dict[str, Any]] = []
    flags: dict[str, Any] = {}
    i = 0
    n = len(data)
    while i < n:
        start = i
        dif = data[i]
        i += 1
        if dif == 0x2F:  # idle filler
            continue
        if dif in (0x0F, 0x1F):
            flags["manufacturer_data"] = data[i:].hex(" ")
            if dif == 0x1F:
                flags["more_records_follow"] = True
            break
        storage = (dif >> 6) & 1
        tariff = 0
        subunit = 0
        shift = 1
        tshift = 0
        sshift = 0
        ext = dif & 0x80
        while ext and i < n:
            dife = data[i]
            i += 1
            storage |= (dife & 0x0F) << shift
            shift += 4
            tariff |= ((dife >> 4) & 0x03) << tshift
            tshift += 2
            subunit |= ((dife >> 6) & 1) << sshift
            sshift += 1
            ext = dife & 0x80
        if i >= n:
            recs.append({"error": "record truncated after DIF", "offset": start})
            break
        vif = data[i]
        i += 1
        vifes: list[int] = []
        if vif in (0xFD, 0xFB):
            if i >= n:
                break
            code = data[i]
            i += 1
            info = vif_fd(code) if vif == 0xFD else vif_fb(code)
            vifes.append(code)
            more = code & 0x80
        else:
            info = vif_info(vif)
            more = vif & 0x80
        while more and i < n:
            vifes.append(data[i])
            more = data[i] & 0x80
            i += 1
        if (vif & 0x7F) == 0x7C and i < n:
            # Plain-text VIF: length byte + ASCII unit, characters in reverse order. EN 13757-3
            # places it after the VIFEs; meters differ, treat as unverified.
            ln = data[i]
            plain_unit = data[i + 1 : i + 1 + ln][::-1].decode("latin-1", "replace")
            i += 1 + ln
            info = {"quantity": "plain text unit", "unit": plain_unit, "exp": 0}
        dfield = dif & 0x0F
        rec: dict[str, Any] = {
            "quantity": info["quantity"],
            "function": FUNCTION[(dif >> 4) & 0x03],
            "storage": storage,
            "tariff": tariff,
            "subunit": subunit,
            "dif": f"0x{dif:02X}",
            "vif": f"0x{vif:02X}",
        }
        if vifes:
            rec["vife"] = " ".join(f"{v:02X}" for v in vifes)
        if dfield == 0xD:  # variable length
            if i >= n:
                break
            lvar = data[i]
            i += 1
            if lvar <= 0xBF:
                raw = data[i : i + lvar]
                i += lvar
                rec["value"] = raw[::-1].decode("latin-1", "replace")
            elif lvar <= 0xDF:
                ln = lvar & 0x0F
                raw = data[i : i + ln]
                i += ln
                v = bcd_to_int(raw)
                rec["value"] = -v if (lvar >= 0xD0 and isinstance(v, int)) else v
            else:
                ln = lvar & 0x0F
                raw = data[i : i + ln]
                i += ln
                rec["value"] = raw.hex(" ")
            recs.append(rec)
            continue
        ln = DATA_LEN.get(dfield, 0)
        raw = data[i : i + ln]
        if len(raw) < ln:
            rec["error"] = "record truncated"
            recs.append(rec)
            break
        i += ln
        rec["raw"] = raw.hex(" ")
        value: Any
        if info.get("type") == "G" and ln == 2:
            value = decode_date_g(raw)
        elif info.get("type") == "F" and ln == 4:
            value = decode_datetime_f(raw)
        elif info.get("type") == "F" and ln == 6:
            value = decode_datetime_f(raw[1:5]) + f":{raw[0] & 0x3F:02d}"
        elif dfield == 0x5:
            import struct

            value = struct.unpack("<f", raw)[0]
        elif dfield in (0x9, 0xA, 0xB, 0xC, 0xE):
            value = bcd_to_int(raw)
        elif ln:
            value = int.from_bytes(raw, "little", signed=True)
        else:
            value = None
        if info.get("quantity") in ("fabrication number", "enhanced identification", "bus address", "access number", "medium", "manufacturer", "model / version", "firmware version", "software version", "hardware version", "error flags"):
            rec["value"] = value
        elif isinstance(value, (int, float)) and not isinstance(value, bool) and "exp" in info:
            scaled = value * (10 ** info["exp"])
            rec["value"] = round(scaled, max(0, -info["exp"]) + 3) if isinstance(scaled, float) else scaled
            rec["unit"] = info.get("unit", "")
        else:
            rec["value"] = value
            if info.get("unit"):
                rec["unit"] = info["unit"]
        recs.append(rec)
    return recs, flags


def decode_rsp_ud(t: dict[str, Any]) -> dict[str, Any]:
    """Long frame RSP_UD -> header + records."""
    ci = t["ci"]
    data = t["data"]
    out: dict[str, Any] = {"address": t["a"], "c": f"0x{t['c']:02X}", "ci": f"0x{ci:02X}"}
    if ci in (0x72, 0x76):
        if len(data) < 12:
            raise MbusError("RSP_UD too short for the 12-byte header")
        h = data[:12]
        if ci == 0x76:
            out["note"] = "CI 0x76: multi-byte fields are MSB first; this decoder assumes LSB first, values may be wrong"
        m = int.from_bytes(h[4:6], "little")
        out.update(
            id=f"{bcd_to_int(h[0:4]):08d}" if isinstance(bcd_to_int(h[0:4]), int) else bcd_to_int(h[0:4]),
            manufacturer=manufacturer_code(m),
            manufacturer_raw=f"0x{m:04X}",
            version=h[6],
            medium=MEDIUM.get(h[7], f"0x{h[7]:02X}"),
            access_number=h[8],
            status=f"0x{h[9]:02X}",
            signature=h[10:12].hex(),
        )
        if h[9]:
            st = []
            if h[9] & 0x03 == 1:
                st.append("application busy")
            if h[9] & 0x03 == 2:
                st.append("application error")
            if h[9] & 0x03 == 3:
                st.append("abnormal condition / alarm")
            if h[9] & 0x04:
                st.append("power low")
            if h[9] & 0x08:
                st.append("permanent error")
            if h[9] & 0x10:
                st.append("temporary error")
            out["status_flags"] = st
        body = data[12:]
    elif ci == 0x7A:
        out.update(access_number=data[0], status=f"0x{data[1]:02X}", signature=data[2:4].hex())
        body = data[4:]
    elif ci == 0x78:
        body = data
    else:
        out["data_hex"] = data.hex(" ")
        out["note"] = f"CI 0x{ci:02X} is not a variable data response; not decoded"
        return out
    recs, flags = decode_records(body)
    out["records"] = recs
    out.update(flags)
    return out


def decode_hex(frame: bytes) -> dict[str, Any]:
    t, _ = parse_telegram(frame)
    if t is None:
        raise MbusError("not a complete M-Bus telegram (starts with 0x68 or 0x10, ends with 0x16)")
    if t["type"] == "ack":
        return {"type": "ack (0xE5)"}
    if not t["checksum_ok"]:
        raise MbusError("M-Bus checksum or stop byte wrong")
    if t["type"] == "short":
        names = {SND_NKE: "SND_NKE", 0x5B: "REQ_UD2", 0x7B: "REQ_UD2 (FCB)", 0x5A: "REQ_UD1", 0x7A: "REQ_UD1 (FCB)"}
        return {"type": "short", "c": names.get(t["c"], f"0x{t['c']:02X}"), "address": t["a"]}
    if t["c"] & 0x0F == 0x08:
        return {"type": "RSP_UD", **decode_rsp_ud(t)}
    return {"type": t["type"], "c": f"0x{t['c']:02X}", "address": t["a"], "ci": f"0x{t['ci']:02X}", "data": t["data"].hex(" ")}


# ----------------------------------------------------------------------------- master


def _hint(addr: str) -> str:
    return (
        f"no reply from {addr}. Check: line speed (2400 8E1 typical, 300 for factory-new meters), the level converter powers the bus "
        "(36 V between the two M-Bus wires), the meter's primary address (0 when unconfigured; use secondary addressing otherwise), "
        "and that the meter's M-Bus module is fitted/enabled."
    )


def _exchange(conn: "Connection", frame: bytes, timeout: float, want: str) -> tuple[dict[str, Any] | None, bytes]:
    def complete(buf: bytes) -> bool:
        b = buf.lstrip(b"\x00\xff")
        if want == "ack":
            return bool(b) and b[0] == ACK
        t, _ = parse_telegram(b)
        return t is not None and t.get("type") in ("long", "control")

    r = conn.transact(frame, timeout=timeout, complete=complete, strip_echo=True, idle=None)
    rx = r["rx"].lstrip(b"\x00\xff")
    if not rx:
        return None, r["rx"]
    t, _ = parse_telegram(rx)
    return t, r["rx"]


def snd_nke(conn: "Connection", address: int, timeout: float = 0.5) -> bool:
    t, raw = _exchange(conn, short_frame(SND_NKE, address), timeout, "ack")
    if t is None and raw:
        raise MbusError(f"garbled reply to SND_NKE at address {address}: {raw[:20].hex(' ')} (collision of several meters, or wrong baud/parity)")
    return bool(t and t["type"] == "ack")


def req_ud2(conn: "Connection", address: int, fcb: bool = False, timeout: float = 1.5) -> dict[str, Any]:
    t, raw = _exchange(conn, short_frame(REQ_UD2_FCB if fcb else REQ_UD2, address), timeout, "long")
    if t is None:
        if raw:
            raise MbusError(f"reply to REQ_UD2 at address {address} is not a valid long frame: {raw[:32].hex(' ')} (collision, wrong baud/parity, or incomplete; increase timeout)")
        raise MbusError(_hint(f"address {address}"))
    if not t.get("checksum_ok"):
        raise MbusError(f"RSP_UD from address {address} has a bad checksum: line noise or wrong parity (M-Bus is 8E1)")
    return t


def select_secondary(conn: "Connection", secondary_id: str, manufacturer: str | None = None, timeout: float = 0.5) -> str:
    """Returns 'selected', 'none' or 'collision'."""
    m = manufacturer_number(manufacturer) if manufacturer else 0xFFFF
    r = conn.transact(select_frame(secondary_id, m), timeout=timeout, complete=lambda b: b.lstrip(b"\x00\xff")[:1] == bytes([ACK]), strip_echo=True, idle=None)
    rx = r["rx"].lstrip(b"\x00\xff")
    if rx == bytes([ACK]):
        return "selected"
    if not rx:
        return "none"
    return "collision"


def read_meter(conn: "Connection", address: int | None = None, secondary_id: str | None = None, reset: bool = True, max_telegrams: int = 4, timeout: float = 1.5) -> dict[str, Any]:
    if (address is None) == (secondary_id is None):
        raise ValueError("give either a primary address (0-250, 254) or a secondary_id")
    if secondary_id is not None:
        if reset:
            conn.write(short_frame(SND_NKE, SECONDARY))  # deselect everyone (no answer expected for 0xFD reset by some)
            time.sleep(0.15)
            conn.flush_input()
        st = select_secondary(conn, secondary_id)
        if st != "selected":
            raise MbusError(f"secondary select {secondary_id}: {st}. " + ("Several meters match: give the full 8-digit id." if st == "collision" else _hint(f"secondary id {secondary_id}")))
        a = SECONDARY
    else:
        if not (0 <= address <= 250 or address == 254):
            raise ValueError("primary address must be 0-250 (or 254 for 'whoever is on the bus', one meter only)")
        a = address
        if reset:
            snd_nke(conn, a, timeout=0.5)  # meters may not ACK a reset; carry on regardless
    out: dict[str, Any] = {"telegrams": []}
    fcb = True
    records: list[dict[str, Any]] = []
    for _k in range(max_telegrams):
        t = req_ud2(conn, a, fcb=fcb, timeout=timeout)
        d = decode_rsp_ud(t)
        out["telegrams"].append(t["raw"].hex(" "))
        records.extend(d.pop("records", []))
        for k, v in d.items():
            out.setdefault(k, v)
        if not d.get("more_records_follow"):
            break
        fcb = not fcb
    out["records"] = records
    return out


def scan_primary(conn: "Connection", first: int = 0, last: int = 250, timeout: float = 0.3, retries: int = 1) -> dict[str, Any]:
    found, garbled = [], []
    for a in range(first, last + 1):
        for _ in range(retries + 1):
            try:
                if snd_nke(conn, a, timeout):
                    found.append(a)
                    break
            except MbusError:
                garbled.append(a)
                break
    return {"found": found, "garbled": garbled}


def scan_secondary(conn: "Connection", timeout: float = 0.5, max_selects: int = 400) -> dict[str, Any]:
    """Wildcard tree search over the 8 identification digits (as libmbus does)."""
    found: list[str] = []
    count = 0

    def probe(prefix: str) -> None:
        nonlocal count
        if count >= max_selects:
            return
        for d in "0123456789":
            if count >= max_selects:
                return
            pat = (prefix + d).ljust(8, "F")
            count += 1
            st = select_secondary(conn, pat, timeout=timeout)
            if st == "none":
                continue
            if len(prefix) + 1 == 8:
                if st == "selected":
                    found.append(pat)
                continue
            if st == "selected":
                found.append(pat)  # one meter matches the pattern; confirm its full id by reading
            else:
                probe(prefix + d)

    probe("")
    # Turn wildcard hits into full ids by reading the selected meter.
    ids = []
    for pat in found:
        if "F" not in pat:
            ids.append(pat)
            continue
        if select_secondary(conn, pat, timeout=timeout) == "selected":
            try:
                t = req_ud2(conn, SECONDARY, timeout=1.5)
                d = decode_rsp_ud(t)
                ids.append(str(d.get("id", pat)))
            except MbusError:
                ids.append(pat)
    return {"ids": ids, "selects": count, "complete": count < max_selects}
