"""Omron Host Link (SYSMAC WAY) C-mode commands and FINS over Host Link.

C-mode command frame (ASCII):
    "@" unit(2 decimal digits, 00-31) header(2) text FCS(2 hex) "*" CR
Response:
    "@" unit header end_code(2 hex) data FCS "*" CR
FCS = XOR of every character from "@" to the end of the text, written as 2 upper-case hex digits.
Known example: "@00RD0000000157*\r" reads 1 word at DM 0000 (FCS 57); "@00MS5E*\r" is a status read.

Long messages are split into frames of at most 131 characters. A frame that ends in
FCS + CR (no "*") is an intermediate frame: the receiver answers with a lone CR (the
"delimiter") to ask for the next one; the last frame ends in FCS "*" CR. FCS is computed
per frame over that frame's characters. Words are not split across frames.

FINS over Host Link (CS/CJ/CP series): header code "FA":
    "@" unit "FA" wait(1 hex digit, x10 ms) ICF(2) DA2(2) SA2(2) SID(2) FINS-command-hex FCS "*" CR
with ICF/DA2/SA2/SID "00" when talking to the CPU the cable is plugged into.
The response layout is parsed flexibly (see `parse_fins_response`) because sources differ on
whether a 2-character Host Link end code precedes the ICF in the response.

Line: 9600 7E2, unit 0 are the factory defaults of the Host Link port on CP1E/CP1H/CJ1/CS1.
Sources: Omron W342 (C-mode / FINS command reference for CS/CJ), CPM/CQM1 Host Link manuals.
Not yet exercised against a real PLC.
"""

from __future__ import annotations

import struct
from functools import reduce
from typing import TYPE_CHECKING, Any

from . import ProtocolError
from .serial_exchange import exchange, line_settings

if TYPE_CHECKING:
    from ..connection import Connection

DEFAULT_LINE = "9600 7E2"

#: C-mode end codes (W342 "End Codes"), name and what to check.
END_CODES: dict[int, tuple[str, str]] = {
    0x00: ("normal completion", ""),
    0x01: ("not executable in RUN mode", "Switch the PLC to MONITOR or PROGRAM mode for this command."),
    0x02: ("not executable in MONITOR mode", "Switch the PLC to PROGRAM mode for this command."),
    0x03: ("UM write-protected", "The user program memory is write-protected (DIP switch / password)."),
    0x04: ("address over", "The address or count is beyond the area on this CPU model."),
    0x0B: ("not executable in PROGRAM mode", "Switch the PLC to MONITOR or RUN mode."),
    0x13: ("FCS error", "The PLC saw a checksum error: noise, wrong framing (Host Link default 7E2) or wrong baud."),
    0x14: ("format error", "Command text is malformed or the wrong length for this header code."),
    0x15: ("entry number data error", "Address/count out of range or not decimal where required."),
    0x16: ("command not supported", "This CPU does not support the header code."),
    0x18: ("frame length error", "Frame longer than 131 characters."),
    0x19: ("not executable", "The command cannot be executed now (e.g. items not registered, access right held elsewhere)."),
    0x20: ("could not create I/O table", ""),
    0x21: ("not executable due to CPU error", "The CPU has an error: check the ERR indicator."),
    0x23: ("user memory protected", ""),
    0xA3: ("aborted due to FCS error in transmit data", "Multi-frame transfer aborted: checksum error in a later frame."),
    0xA4: ("aborted due to format error in transmit data", ""),
    0xA5: ("aborted due to entry number data error in transmit data", ""),
    0xA8: ("aborted due to frame length error in transmit data", ""),
}

#: C-mode memory area -> (read header, write header). LR exists on C-series / CPM; on CS/CJ
#: C-mode maps LR to CIO 1000-1199. TC = timer/counter present values.
AREAS: dict[str, tuple[str, str]] = {
    "DM": ("RD", "WD"),
    "D": ("RD", "WD"),
    "CIO": ("RR", "WR"),
    "IR": ("RR", "WR"),
    "SR": ("RR", "WR"),
    "HR": ("RH", "WH"),
    "H": ("RH", "WH"),
    "LR": ("RL", "WL"),
    "AR": ("RJ", "WJ"),
    "A": ("RJ", "WJ"),
    "TC": ("RC", "WC"),
}

#: Operating mode values for SC (status change). Mode data per W342: 00 PROGRAM, 02 MONITOR, 03 RUN.
SC_MODES = {"PROGRAM": 0x00, "MONITOR": 0x02, "RUN": 0x03}

MAX_FRAME = 131

# --------------------------------------------------------------------------- FINS
#: FINS memory area codes for CS/CJ/CP series (word access, bit access). CV-mode PLCs differ.
FINS_AREAS_WORD = {"CIO": 0xB0, "WR": 0xB1, "W": 0xB1, "HR": 0xB2, "H": 0xB2, "AR": 0xB3, "A": 0xB3, "DM": 0x82, "D": 0x82, "TIM": 0x89, "CNT": 0x89, "EM": 0x98}
FINS_AREAS_BIT = {"CIO": 0x30, "WR": 0x31, "W": 0x31, "HR": 0x32, "H": 0x32, "AR": 0x33, "A": 0x33, "DM": 0x02, "D": 0x02}

#: FINS main response code (MRES) classes; well-known.
FINS_MRES = {
    0x00: "normal completion / service canceled",
    0x01: "local node error",
    0x02: "destination node error",
    0x03: "controller error",
    0x04: "service not supported",
    0x05: "routing table error",
    0x10: "command format error",
    0x11: "parameter error (area, address or count)",
    0x20: "read not possible",
    0x21: "write not possible",
    0x22: "not executable in the current operating mode",
    0x23: "no such device",
    0x24: "cannot start/stop",
    0x25: "unit error",
    0x26: "command error",
    0x30: "access right error",
    0x40: "abort",
}
FINS_CODES = {
    (0x00, 0x00): "normal completion",
    (0x00, 0x01): "service canceled",
    (0x04, 0x01): "undefined command",
    (0x04, 0x02): "not supported by model/version",
    (0x10, 0x01): "command too long",
    (0x10, 0x02): "command too short",
    (0x10, 0x03): "elements/data do not match",
    (0x10, 0x04): "command format error",
    (0x11, 0x01): "area classification missing (unknown area code)",
    (0x11, 0x02): "access size error",
    (0x11, 0x03): "address range error",
    (0x11, 0x04): "address range exceeded",
    (0x11, 0x06): "program missing",
    (0x11, 0x0B): "response too long",
    (0x11, 0x0C): "parameter error",
    (0x21, 0x01): "read-only area",
    (0x21, 0x02): "protected",
}


class HostLinkError(ProtocolError):
    def __init__(self, message: str, code: int | None = None):
        super().__init__(message)
        self.code = code


# --------------------------------------------------------------------------- framing


def fcs(text: str) -> str:
    """Host Link FCS: XOR of the characters, as 2 upper-case hex digits."""
    return f"{reduce(lambda a, ch: a ^ ord(ch), text, 0):02X}"


def build_frame(unit: int, header: str, text: str = "") -> bytes:
    """Single-frame command: '@' unit header text FCS '*' CR."""
    if not 0 <= unit <= 31:
        raise ValueError("Host Link unit number must be 0-31")
    body = f"@{unit:02d}{header.upper()}{text}"
    return (body + fcs(body) + "*\r").encode("ascii")


def split_frames(unit: int, header: str, text: str, unit_chars: int = 4) -> list[bytes]:
    """Command frames for `text`, split so that no frame exceeds 131 characters and no
    `unit_chars`-character word is split across frames."""
    head = f"@{unit:02d}{header.upper()}"
    if len(head) + len(text) + 4 <= MAX_FRAME:
        return [build_frame(unit, header, text)]
    frames: list[bytes] = []
    first_room = ((MAX_FRAME - 4 - len(head)) // unit_chars) * unit_chars
    # The leading non-data part of the text (address etc.) must sit in the first frame.
    chunks = [text[:first_room]]
    rest = text[first_room:]
    room = ((MAX_FRAME - 4) // unit_chars) * unit_chars
    while rest:
        chunks.append(rest[:room])
        rest = rest[room:]
    for i, chunk in enumerate(chunks):
        body = (head if i == 0 else "") + chunk
        last = i == len(chunks) - 1
        frames.append((body + fcs(body) + ("*\r" if last else "\r")).encode("ascii"))
    return frames


def check_frame(raw: bytes) -> tuple[str, bool]:
    """Verify one received frame's FCS. Returns (body without FCS/terminator, is_last)."""
    try:
        s = raw.decode("ascii")
    except UnicodeDecodeError as e:
        raise HostLinkError(f"non-ASCII bytes in Host Link reply {raw!r}: wrong framing? Host Link uses {DEFAULT_LINE} by default") from e
    if s.endswith("*\r"):
        body, got, last = s[:-4], s[-4:-2], True
    elif s.endswith("\r"):
        body, got, last = s[:-3], s[-3:-1], False
    else:
        raise HostLinkError(f"Host Link reply not terminated by '*CR' or CR: {raw!r}")
    if fcs(body) != got.upper():
        raise HostLinkError(f"FCS mismatch in reply {raw!r} (got {got}, computed {fcs(body)}): noise or wrong framing (default {DEFAULT_LINE})")
    return body, last


def end_code_error(code: int, header: str) -> HostLinkError:
    name, hint = END_CODES.get(code, (f"end code {code:02X}", ""))
    msg = f"Host Link {header} failed: end code {code:02X} {name}"
    return HostLinkError(msg + (f". {hint}" if hint else ""), code)


# --------------------------------------------------------------------------- FINS helpers


def fins_memory_read(area: str, address: int, count: int, bit: int = 0, bits: bool = False) -> bytes:
    codes = FINS_AREAS_BIT if bits else FINS_AREAS_WORD
    try:
        code = codes[area.upper()]
    except KeyError:
        raise ValueError(f"FINS area must be one of {', '.join(codes)}") from None
    return bytes([0x01, 0x01, code]) + struct.pack(">HBH", address, bit, count)


def fins_memory_write(area: str, address: int, values: list[int]) -> bytes:
    try:
        code = FINS_AREAS_WORD[area.upper()]
    except KeyError:
        raise ValueError(f"FINS area must be one of {', '.join(FINS_AREAS_WORD)}") from None
    return bytes([0x01, 0x02, code]) + struct.pack(">HBH", address, 0, len(values)) + b"".join(struct.pack(">H", v & 0xFFFF) for v in values)


def fins_end_code_text(mres: int, sres: int) -> str:
    m, s = mres & 0x7F, sres & 0x3F
    t = FINS_CODES.get((m, s)) or FINS_MRES.get(m, "unknown")
    flags = []
    if mres & 0x80:
        flags.append("relay error")
    if sres & 0x80:
        flags.append("PLC fatal error flag")
    if sres & 0x40:
        flags.append("PLC non-fatal error flag")
    return t + (f" ({', '.join(flags)})" if flags else "")


def build_fins_frame(unit: int, fins: bytes, wait: int = 0, icf: int = 0, da2: int = 0, sa2: int = 0, sid: int = 0) -> bytes:
    if not 0 <= wait <= 15:
        raise ValueError("response wait time is one hex digit, 0-15 (x10 ms)")
    text = f"{wait:X}{icf:02X}{da2:02X}{sa2:02X}{sid:02X}" + fins.hex().upper()
    return build_frame(unit, "FA", text)


def parse_fins_response(body_after_header: str, command: bytes) -> dict[str, Any]:
    """`body_after_header`: everything after '@uuFA' (frames joined, FCS removed).

    W342 shows the response as ICF DA2 SA2 SID MRC SRC MRES SRES data; some
    implementations show a 2-character end code before the ICF. Both are accepted by
    locating the echoed command code."""
    cmd = command[:2].hex().upper()
    s = body_after_header
    for off, has_end in ((10, True), (8, False)):
        if s[off : off + 4] == cmd and len(s) >= off + 8:
            out: dict[str, Any] = {}
            base = 2 if has_end else 0
            if has_end:
                out["hostlink_end_code"] = s[0:2]
                ec = int(s[0:2], 16)
                if ec:
                    raise end_code_error(ec, "FA")
            out.update(icf=s[base : base + 2], da2=s[base + 2 : base + 4], sa2=s[base + 4 : base + 6], sid=s[base + 6 : base + 8])
            mres, sres = int(s[off + 4 : off + 6], 16), int(s[off + 6 : off + 8], 16)
            out.update(mres=mres, sres=sres, end_code=f"{mres:02X}{sres:02X}", end_text=fins_end_code_text(mres, sres))
            out["data"] = bytes.fromhex(s[off + 8 :])
            return out
    if len(s) == 2:
        raise end_code_error(int(s, 16), "FA")
    raise HostLinkError(f"cannot parse FINS-over-Host-Link response {s!r} (command {cmd} not echoed)")


# --------------------------------------------------------------------------- client


class HostLinkClient:
    def __init__(self, conn: "Connection", unit: int = 0, timeout: float = 1.0):
        if not 0 <= unit <= 31:
            raise ValueError("Host Link unit number must be 0-31")
        self.c = conn
        self.unit = unit
        self.timeout = timeout

    # -- transport --------------------------------------------------------
    def _rx_frame(self, req: bytes, may_equal: bool = False) -> bytes:
        raw = exchange(self.c, req, complete=lambda b: b.endswith(b"\r"), timeout=self.timeout, reply_may_equal_request=may_equal)
        if not raw:
            raise HostLinkError(
                f"no reply from Host Link unit {self.unit}. Check: line settings (now {line_settings(self.c)}, PLC default {DEFAULT_LINE}), "
                "the PLC port is set to Host Link (not NT Link / Toolbus / serial gateway), unit number, cable (RS-232 TX/RX crossed, CS1W-CIF31 or similar)."
            )
        return raw

    def command(self, header: str, text: str = "", end_code: bool = True, unit_chars: int = 4, may_equal: bool = False) -> dict[str, Any]:
        """Send a C-mode command (multi-frame both ways). Returns {"header", "end_code", "data", "frames"}."""
        header = header.upper()
        frames = split_frames(self.unit, header, text, unit_chars)
        for f in frames[:-1]:
            raw = self._rx_frame(f)
            if raw != b"\r":  # PLC answers the delimiter with CR; anything else is an error response
                return self._parse_reply([check_frame(raw)[0]], header, end_code)
        raw = self._rx_frame(frames[-1], may_equal)
        bodies = []
        while True:
            body, last = check_frame(raw)
            bodies.append(body)
            if last:
                break
            if len(bodies) > 200:
                raise HostLinkError("more than 200 response frames: aborting")
            raw = self._rx_frame(b"\r")  # delimiter: ask for the next frame
        return self._parse_reply(bodies, header, end_code)

    def _parse_reply(self, bodies: list[str], header: str, end_code: bool) -> dict[str, Any]:
        first = bodies[0]
        if not first.startswith("@") or len(first) < 5:
            raise HostLinkError(f"reply does not start with '@uu': {first!r}")
        unit = int(first[1:3]) if first[1:3].isdigit() else None
        hdr = first[3:5]
        if unit != self.unit:
            raise HostLinkError(f"reply from unit {first[1:3]}, expected {self.unit:02d}: two PLCs with the same unit number, or noise")
        if hdr == "IC":
            raise HostLinkError(f"PLC answered IC (undefined command) to header {header}: this CPU does not support it", 0x16)
        if hdr != header:
            raise HostLinkError(f"reply header {hdr!r} does not match command {header!r}")
        rest = first[5:]
        out: dict[str, Any] = {"header": hdr, "frames": len(bodies)}
        if end_code:
            if len(rest) < 2:
                raise HostLinkError(f"reply too short for an end code: {first!r}")
            ec = int(rest[:2], 16)
            out["end_code"] = ec
            if ec:
                raise end_code_error(ec, header)
            rest = rest[2:]
        out["data"] = rest + "".join(bodies[1:])
        return out

    # -- C-mode -----------------------------------------------------------
    @staticmethod
    def _area(area: str) -> tuple[str, str]:
        try:
            return AREAS[area.upper()]
        except KeyError:
            raise ValueError(f"Host Link area must be one of {', '.join(AREAS)}") from None

    def read(self, area: str, address: int, count: int) -> list[int]:
        hdr = self._area(area)[0]
        if not (0 <= address <= 9999 and 1 <= count <= 9999):
            raise ValueError("address 0-9999 and count 1-9999 (4 decimal digits each)")
        data = self.command(hdr, f"{address:04d}{count:04d}")["data"]
        if len(data) != 4 * count:
            raise HostLinkError(f"expected {count} words ({4 * count} hex digits), got {len(data)} digits")
        return [int(data[i : i + 4], 16) for i in range(0, len(data), 4)]

    def write(self, area: str, address: int, values: list[int]) -> dict[str, Any]:
        hdr = self._area(area)[1]
        if not 0 <= address <= 9999:
            raise ValueError("address 0-9999")
        if not values:
            raise ValueError("no values to write")
        text = f"{address:04d}" + "".join(f"{v & 0xFFFF:04X}" for v in values)
        r = self.command(hdr, text)
        return {"written": len(values), "frames": r["frames"]}

    def status(self) -> dict[str, Any]:
        """MS: status read. The mode decoding of the status word is best effort (see comment)."""
        data = self.command("MS")["data"]
        out: dict[str, Any] = {"raw": data}
        if len(data) >= 4:
            word = int(data[:4], 16)
            out["status_word"] = f"0x{word:04X}"
            # W342: operating mode in the two low bits of the first status byte, 00 PROGRAM,
            # 10 RUN, 11 MONITOR. Not confirmed on hardware: compare with the PLC's indicators.
            mode_bits = (word >> 8) & 0x03
            out["mode_bits"] = mode_bits
            out["mode_guess"] = {0: "PROGRAM", 2: "RUN", 3: "MONITOR"}.get(mode_bits, "unknown")
        if len(data) > 4:
            out["message"] = data[4:].strip()
        return out

    def set_mode(self, mode: str) -> dict[str, Any]:
        m = mode.upper()
        if m not in SC_MODES:
            raise ValueError("mode must be PROGRAM, MONITOR or RUN")
        self.command("SC", f"{SC_MODES[m]:02X}", may_equal=True)  # reply "@uuSC00" equals the request for PROGRAM
        return {"mode": m}

    def test(self, text: str = "WIREPILOT TEST") -> dict[str, Any]:
        """TS: the PLC returns the same characters (no end code)."""
        if len(text) > 122:
            raise ValueError("test text at most 122 characters")
        r = self.command("TS", text, end_code=False, unit_chars=1, may_equal=True)
        return {"sent": text, "returned": r["data"], "ok": r["data"] == text}

    # -- FINS over Host Link -----------------------------------------------
    def fins(self, command: bytes, wait: int = 0) -> dict[str, Any]:
        req = build_fins_frame(self.unit, command, wait)
        text = req.decode()[5:-4]  # strip "@uuFA" and FCS*CR
        r = self.command("FA", text, end_code=False, unit_chars=2)
        out = parse_fins_response(r["data"], command)
        out["frames"] = r["frames"]
        return out

    def fins_read(self, area: str, address: int, count: int) -> list[int]:
        r = self.fins(fins_memory_read(area, address, count))
        if r["mres"] & 0x7F or r["sres"] & 0x3F:
            raise HostLinkError(f"FINS memory area read failed: end code {r['end_code']} {r['end_text']}", r["mres"] << 8 | r["sres"])
        d = r["data"]
        return list(struct.unpack(f">{len(d) // 2}H", d[: len(d) // 2 * 2]))

    def fins_write(self, area: str, address: int, values: list[int]) -> dict[str, Any]:
        r = self.fins(fins_memory_write(area, address, values))
        if r["mres"] & 0x7F or r["sres"] & 0x3F:
            raise HostLinkError(f"FINS memory area write failed: end code {r['end_code']} {r['end_text']}", r["mres"] << 8 | r["sres"])
        return {"written": len(values)}

    def fins_controller_status(self) -> dict[str, Any]:
        """FINS 06 01 controller status read."""
        r = self.fins(bytes([0x06, 0x01]))
        if r["mres"] & 0x7F or r["sres"] & 0x3F:
            raise HostLinkError(f"FINS controller status read failed: {r['end_code']} {r['end_text']}")
        d = r["data"]
        out: dict[str, Any] = {"raw": d.hex(" ")}
        if len(d) >= 2:
            out["status"] = {0x00: "stop", 0x01: "run", 0x80: "CPU on standby"}.get(d[0], f"0x{d[0]:02X}")
            out["mode"] = {0x00: "PROGRAM", 0x02: "MONITOR", 0x04: "RUN"}.get(d[1], f"0x{d[1]:02X}")
        if len(d) >= 6:
            out["fatal_error_data"] = f"0x{d[2]:02X}{d[3]:02X}"
            out["non_fatal_error_data"] = f"0x{d[4]:02X}{d[5]:02X}"
        if len(d) >= 10:
            out["error_code"] = f"0x{d[8]:02X}{d[9]:02X}"
        if len(d) > 10:
            out["error_message"] = d[10:26].decode("ascii", "replace").strip("\x00 ")
        return out

    def fins_controller_data(self) -> dict[str, Any]:
        """FINS 05 01 controller data read: model and version strings (20 bytes each)."""
        r = self.fins(bytes([0x05, 0x01, 0x00]))
        if r["mres"] & 0x7F or r["sres"] & 0x3F:
            raise HostLinkError(f"FINS controller data read failed: {r['end_code']} {r['end_text']}")
        d = r["data"]
        return {"model": d[:20].decode("ascii", "replace").strip("\x00 "), "version": d[20:40].decode("ascii", "replace").strip("\x00 "), "raw_len": len(d)}
