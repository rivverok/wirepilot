"""DNP3 (IEEE 1815) master: data link layer, transport layer, application layer.

The same bytes run over TCP (port 20000), UDP (20000) and serial RS-232/RS-485.

Data link frame (FT3):
    05 64 LEN CTRL DEST(lo hi) SRC(lo hi) CRC(lo hi)  [up to 16 data bytes + CRC] ...
LEN counts CTRL, DEST, SRC and the user data (not the CRCs): 5 + n. The CRC is
CRC-16/DNP (poly 0x3D65 reflected, init 0, final xor 0xFFFF), low byte first, after
the 8-byte header and after every 16-byte data block.

Transport header: one byte, FIN 0x80, FIR 0x40, 6-bit sequence. Application fragment:
control (FIR 0x80, FIN 0x40, CON 0x20, UNS 0x10, 4-bit SEQ), function code, then for
responses the 2-byte IIN, then object headers (group, variation, qualifier, range).

Written from IEEE 1815-2012 as remembered and cross-checked against the behaviour of
opendnp3; object sizes for the less common variations are listed in OBJECTS and were
not all verified against a real outstation. Unknown variations stop the parse with a
note instead of guessing.
"""

from __future__ import annotations

import struct
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from . import ProtocolError

if TYPE_CHECKING:
    from ..connection import Connection

DEFAULT_PORT = 20000
DEFAULT_MASTER = 1
DEFAULT_OUTSTATION = 10

# --------------------------------------------------------------------------- CRC


def _crc_table() -> list[int]:
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0xA6BC if c & 1 else c >> 1  # 0xA6BC = 0x3D65 bit-reversed
        t.append(c)
    return t


_T = _crc_table()


def crc16_dnp(data: bytes) -> int:
    """CRC-16/DNP, same result as checksums.ALGORITHMS['crc16_dnp'] (table version, faster)."""
    c = 0
    for b in data:
        c = (c >> 8) ^ _T[(c ^ b) & 0xFF]
    return c ^ 0xFFFF


def _crc_bytes(data: bytes) -> bytes:
    return struct.pack("<H", crc16_dnp(data))


class Dnp3Error(ProtocolError):
    pass


# --------------------------------------------------------------------------- data link layer

LINK_PRIMARY = {
    0: "RESET_LINK_STATES",
    1: "RESET_USER_PROCESS (obsolete)",
    2: "TEST_LINK_STATES",
    3: "CONFIRMED_USER_DATA",
    4: "UNCONFIRMED_USER_DATA",
    9: "REQUEST_LINK_STATUS",
}
LINK_SECONDARY = {0: "ACK", 1: "NACK", 11: "LINK_STATUS", 14: "LINK_NOT_FUNCTIONING (obsolete)", 15: "NOT_SUPPORTED"}

DIR = 0x80
PRM = 0x40
FCB = 0x20
FCV = 0x10  # primary frames; in secondary frames the same bit is DFC (data flow control)


@dataclass
class LinkFrame:
    control: int
    dest: int
    src: int
    user: bytes = b""
    raw: bytes = b""

    @property
    def dir(self) -> bool:
        return bool(self.control & DIR)

    @property
    def prm(self) -> bool:
        return bool(self.control & PRM)

    @property
    def func(self) -> int:
        return self.control & 0x0F

    def describe(self) -> dict[str, Any]:
        names = LINK_PRIMARY if self.prm else LINK_SECONDARY
        d: dict[str, Any] = {
            "src": self.src,
            "dest": self.dest,
            "dir": "from master" if self.dir else "from outstation",
            "primary": self.prm,
            "function": names.get(self.func, f"reserved {self.func}"),
        }
        if self.prm and self.control & FCV:
            d["fcb"] = int(bool(self.control & FCB))
        if not self.prm and self.control & FCV:
            d["dfc"] = True  # outstation buffers full
        if self.user:
            d["user_data_len"] = len(self.user)
        return d


def link_frame(control: int, dest: int, src: int, user: bytes = b"") -> bytes:
    if len(user) > 250:
        raise ValueError("DNP3 link frames carry at most 250 user data bytes")
    hdr = bytes([0x05, 0x64, 5 + len(user), control]) + struct.pack("<HH", dest, src)
    out = bytearray(hdr + _crc_bytes(hdr))
    for i in range(0, len(user), 16):
        blk = user[i : i + 16]
        out += blk + _crc_bytes(blk)
    return bytes(out)


def link_frame_length(length_field: int) -> int:
    """Total bytes on the wire for a frame whose LEN byte is `length_field`."""
    n = length_field - 5
    return 10 + n + 2 * ((n + 15) // 16)


def parse_link_frame(buf: bytes) -> LinkFrame:
    """Parse one complete frame at the start of `buf` (CRCs checked)."""
    if len(buf) < 10 or buf[0] != 0x05 or buf[1] != 0x64:
        raise Dnp3Error("not a DNP3 link frame (must start 05 64)")
    if _crc_bytes(buf[:8]) != buf[8:10]:
        raise Dnp3Error(f"bad header CRC in {buf[:10].hex(' ')}")
    ln = buf[2]
    if ln < 5:
        raise Dnp3Error(f"length byte {ln} < 5")
    total = link_frame_length(ln)
    if len(buf) < total:
        raise Dnp3Error(f"frame truncated: need {total} bytes, have {len(buf)}")
    user = bytearray()
    i = 10
    remaining = ln - 5
    while remaining > 0:
        n = min(16, remaining)
        blk = buf[i : i + n]
        if _crc_bytes(blk) != buf[i + n : i + n + 2]:
            raise Dnp3Error(f"bad data block CRC at offset {i} (noise, or wrong baud on serial)")
        user += blk
        i += n + 2
        remaining -= n
    dest, src = struct.unpack("<HH", buf[4:8])
    return LinkFrame(buf[3], dest, src, bytes(user), bytes(buf[:total]))


def extract_link_frames(buf: bytearray) -> tuple[list[LinkFrame], list[str]]:
    """Take every complete frame out of `buf` (in place). Garbage before a frame and frames
    with bad CRCs are dropped and reported. An incomplete frame at the end stays in `buf`."""
    frames: list[LinkFrame] = []
    problems: list[str] = []
    while True:
        start = buf.find(b"\x05\x64")
        if start < 0:
            if buf and buf[-1] == 0x05:
                del buf[:-1]
            else:
                if buf:
                    problems.append(f"{len(buf)} bytes outside DNP3 frames dropped")
                buf.clear()
            return frames, problems
        if start:
            problems.append(f"{start} bytes before 05 64 dropped")
            del buf[:start]
        if len(buf) < 10:
            return frames, problems
        if _crc_bytes(bytes(buf[:8])) != bytes(buf[8:10]) or buf[2] < 5:
            problems.append("bad header CRC, resynchronising")
            del buf[:2]
            continue
        total = link_frame_length(buf[2])
        if len(buf) < total:
            return frames, problems
        try:
            frames.append(parse_link_frame(bytes(buf[:total])))
        except Dnp3Error as e:
            problems.append(str(e))
        del buf[:total]


# --------------------------------------------------------------------------- transport layer

TP_FIN = 0x80
TP_FIR = 0x40
MAX_TP_PAYLOAD = 249


def transport_segments(apdu: bytes, seq: int) -> tuple[list[bytes], int]:
    """Split an APDU into transport segments; returns (segments, next sequence)."""
    segs = []
    chunks = [apdu[i : i + MAX_TP_PAYLOAD] for i in range(0, len(apdu), MAX_TP_PAYLOAD)] or [b""]
    for n, chunk in enumerate(chunks):
        h = seq & 0x3F
        if n == 0:
            h |= TP_FIR
        if n == len(chunks) - 1:
            h |= TP_FIN
        segs.append(bytes([h]) + chunk)
        seq = (seq + 1) & 0x3F
    return segs, seq


class Reassembler:
    """Joins transport segments into application fragments, one buffer per source address."""

    def __init__(self) -> None:
        self._bufs: dict[int, bytearray] = {}
        self._next: dict[int, int] = {}
        self.problems: list[str] = []

    def feed(self, src: int, segment: bytes) -> bytes | None:
        if not segment:
            return None
        h = segment[0]
        seq = h & 0x3F
        if h & TP_FIR:
            if src in self._bufs and self._bufs[src]:
                self.problems.append(f"transport: new FIR from {src} discarded {len(self._bufs[src])} bytes of an unfinished fragment")
            self._bufs[src] = bytearray()
        elif src not in self._bufs:
            self.problems.append(f"transport: segment without FIR from {src} dropped (seq {seq})")
            return None
        elif self._next.get(src) != seq:
            self.problems.append(f"transport: sequence {seq} from {src}, expected {self._next.get(src)}; fragment dropped")
            del self._bufs[src]
            return None
        self._bufs[src] += segment[1:]
        self._next[src] = (seq + 1) & 0x3F
        if h & TP_FIN:
            return bytes(self._bufs.pop(src))
        return None


# --------------------------------------------------------------------------- application layer

FUNCTIONS = {
    0: "CONFIRM",
    1: "READ",
    2: "WRITE",
    3: "SELECT",
    4: "OPERATE",
    5: "DIRECT_OPERATE",
    6: "DIRECT_OPERATE_NR",
    7: "IMMED_FREEZE",
    8: "IMMED_FREEZE_NR",
    9: "FREEZE_CLEAR",
    10: "FREEZE_CLEAR_NR",
    11: "FREEZE_AT_TIME",
    12: "FREEZE_AT_TIME_NR",
    13: "COLD_RESTART",
    14: "WARM_RESTART",
    15: "INITIALIZE_DATA",
    16: "INITIALIZE_APPLICATION",
    17: "START_APPLICATION",
    18: "STOP_APPLICATION",
    19: "SAVE_CONFIGURATION",
    20: "ENABLE_UNSOLICITED",
    21: "DISABLE_UNSOLICITED",
    22: "ASSIGN_CLASS",
    23: "DELAY_MEASURE",
    24: "RECORD_CURRENT_TIME",
    25: "OPEN_FILE",
    26: "CLOSE_FILE",
    27: "DELETE_FILE",
    28: "GET_FILE_INFO",
    29: "AUTHENTICATE_FILE",
    30: "ABORT_FILE",
    31: "ACTIVATE_CONFIG",
    32: "AUTHENTICATE_REQ",
    33: "AUTH_REQ_NO_ACK",
    129: "RESPONSE",
    130: "UNSOLICITED_RESPONSE",
    131: "AUTHENTICATE_RESP",
}

IIN1 = ["BROADCAST", "CLASS_1_EVENTS", "CLASS_2_EVENTS", "CLASS_3_EVENTS", "NEED_TIME", "LOCAL_CONTROL", "DEVICE_TROUBLE", "DEVICE_RESTART"]
IIN2 = ["NO_FUNC_CODE_SUPPORT", "OBJECT_UNKNOWN", "PARAMETER_ERROR", "EVENT_BUFFER_OVERFLOW", "ALREADY_EXECUTING", "CONFIG_CORRUPT", "RESERVED_2", "RESERVED_1"]
IIN_HINTS = {
    "DEVICE_RESTART": "outstation restarted; clear it with dnp3_clear_restart (WRITE g80v1 index 7 = 0)",
    "NEED_TIME": "outstation asks for time synchronisation (dnp3_time_sync)",
    "NO_FUNC_CODE_SUPPORT": "outstation does not support the function code of the request",
    "OBJECT_UNKNOWN": "outstation does not have the requested object/variation or point range",
    "PARAMETER_ERROR": "bad qualifier/range or parameter in the request",
    "EVENT_BUFFER_OVERFLOW": "events were lost; poll more often",
    "LOCAL_CONTROL": "some outputs are in local mode and will refuse remote commands",
    "DEVICE_TROUBLE": "outstation reports an abnormal condition",
    "CONFIG_CORRUPT": "outstation configuration is corrupt",
}


def decode_iin(b1: int, b2: int) -> dict[str, Any]:
    bits = [IIN1[i] for i in range(8) if b1 >> i & 1] + [IIN2[i] for i in range(8) if b2 >> i & 1]
    out: dict[str, Any] = {"raw": f"{b1:02X} {b2:02X}", "set": bits}
    hints = [f"{b}: {IIN_HINTS[b]}" for b in bits if b in IIN_HINTS]
    if hints:
        out["hints"] = hints
    return out


# Point flag bit names (bit 0 first). Bit 7 is STATE for binary types.
FLAGS_BINARY = ["ONLINE", "RESTART", "COMM_LOST", "REMOTE_FORCED", "LOCAL_FORCED", "CHATTER_FILTER", "RESERVED", "STATE"]
FLAGS_ANALOG = ["ONLINE", "RESTART", "COMM_LOST", "REMOTE_FORCED", "LOCAL_FORCED", "OVER_RANGE", "REFERENCE_ERR", "RESERVED"]
FLAGS_COUNTER = ["ONLINE", "RESTART", "COMM_LOST", "REMOTE_FORCED", "LOCAL_FORCED", "ROLLOVER", "DISCONTINUITY", "RESERVED"]
FLAGS_BOUT = ["ONLINE", "RESTART", "COMM_LOST", "REMOTE_FORCED", "LOCAL_FORCED", "RESERVED", "RESERVED", "STATE"]

CONTROL_STATUS = {
    0: "SUCCESS",
    1: "TIMEOUT (operate arrived after the select timed out)",
    2: "NO_SELECT (operate without matching select)",
    3: "FORMAT_ERROR",
    4: "NOT_SUPPORTED (point or operation not supported)",
    5: "ALREADY_ACTIVE",
    6: "HARDWARE_ERROR",
    7: "LOCAL (point in local/manual mode)",
    8: "TOO_MANY_OBJS",
    9: "NOT_AUTHORIZED",
    10: "AUTOMATION_INHIBIT",
    11: "PROCESSING_LIMITED",
    12: "OUT_OF_RANGE",
    13: "DOWNSTREAM_LOCAL",
    14: "ALREADY_COMPLETE",
    15: "BLOCKED",
    16: "CANCELLED",
    17: "BLOCKED_OTHER_MASTER",
    18: "DOWNSTREAM_FAIL",
    126: "NON_PARTICIPATING",
    127: "UNDEFINED",
}

CROB_OP = {0: "NUL", 1: "PULSE_ON", 2: "PULSE_OFF", 3: "LATCH_ON", 4: "LATCH_OFF"}
CROB_TCC = {0: "NUL", 1: "CLOSE", 2: "TRIP", 3: "RESERVED"}

# action name -> control code byte
CROB_ACTIONS = {
    "pulse_on": 0x01,
    "pulse_off": 0x02,
    "latch_on": 0x03,
    "latch_off": 0x04,
    "close": 0x41,  # TCC CLOSE + PULSE_ON
    "trip": 0x81,  # TCC TRIP + PULSE_ON
    "nul": 0x00,
}

DOUBLE_BIT = {0: "INTERMEDIATE", 1: "DETERMINED_OFF", 2: "DETERMINED_ON", 3: "INDETERMINATE"}

# (group, variation) -> (size, kind, name)
# size: bytes per object, or "b1"/"b2" for packed 1/2-bit objects, or 0 for no data.
OBJECTS: dict[tuple[int, int], tuple[Any, str, str]] = {
    (1, 1): ("b1", "bin_packed", "Binary Input - packed"),
    (1, 2): (1, "bin_flags", "Binary Input - with flags"),
    (2, 1): (1, "bin_flags", "Binary Input Event - without time"),
    (2, 2): (7, "bin_flags_time", "Binary Input Event - with absolute time"),
    (2, 3): (3, "bin_flags_reltime", "Binary Input Event - with relative time"),
    (3, 1): ("b2", "dbl_packed", "Double-bit Binary Input - packed"),
    (3, 2): (1, "dbl_flags", "Double-bit Binary Input - with flags"),
    (4, 1): (1, "dbl_flags", "Double-bit Binary Input Event - without time"),
    (4, 2): (7, "dbl_flags_time", "Double-bit Binary Input Event - with absolute time"),
    (4, 3): (3, "dbl_flags_reltime", "Double-bit Binary Input Event - with relative time"),
    (10, 1): ("b1", "bin_packed", "Binary Output - packed"),
    (10, 2): (1, "bout_flags", "Binary Output Status - with flags"),
    (11, 1): (1, "bout_flags", "Binary Output Event - status"),
    (11, 2): (7, "bout_flags_time", "Binary Output Event - status with time"),
    (12, 1): (11, "crob", "Control Relay Output Block (CROB)"),
    (13, 1): (1, "cmd_status", "Binary Output Command Event - without time"),
    (13, 2): (7, "cmd_status_time", "Binary Output Command Event - with time"),
    (20, 1): (5, "cnt32_flags", "Counter - 32-bit with flags"),
    (20, 2): (3, "cnt16_flags", "Counter - 16-bit with flags"),
    (20, 5): (4, "cnt32", "Counter - 32-bit without flag"),
    (20, 6): (2, "cnt16", "Counter - 16-bit without flag"),
    (21, 1): (5, "cnt32_flags", "Frozen Counter - 32-bit with flags"),
    (21, 2): (3, "cnt16_flags", "Frozen Counter - 16-bit with flags"),
    (21, 5): (11, "cnt32_flags_time", "Frozen Counter - 32-bit with flags and time"),
    (21, 6): (9, "cnt16_flags_time", "Frozen Counter - 16-bit with flags and time"),
    (21, 9): (4, "cnt32", "Frozen Counter - 32-bit without flag"),
    (21, 10): (2, "cnt16", "Frozen Counter - 16-bit without flag"),
    (22, 1): (5, "cnt32_flags", "Counter Event - 32-bit with flags"),
    (22, 2): (3, "cnt16_flags", "Counter Event - 16-bit with flags"),
    (22, 5): (11, "cnt32_flags_time", "Counter Event - 32-bit with flags and time"),
    (22, 6): (9, "cnt16_flags_time", "Counter Event - 16-bit with flags and time"),
    (23, 1): (5, "cnt32_flags", "Frozen Counter Event - 32-bit with flags"),
    (23, 2): (3, "cnt16_flags", "Frozen Counter Event - 16-bit with flags"),
    (23, 5): (11, "cnt32_flags_time", "Frozen Counter Event - 32-bit with flags and time"),
    (23, 6): (9, "cnt16_flags_time", "Frozen Counter Event - 16-bit with flags and time"),
    (30, 1): (5, "ai32_flags", "Analog Input - 32-bit with flags"),
    (30, 2): (3, "ai16_flags", "Analog Input - 16-bit with flags"),
    (30, 3): (4, "ai32", "Analog Input - 32-bit without flag"),
    (30, 4): (2, "ai16", "Analog Input - 16-bit without flag"),
    (30, 5): (5, "aif32_flags", "Analog Input - single-precision float with flags"),
    (30, 6): (9, "aif64_flags", "Analog Input - double-precision float with flags"),
    (32, 1): (5, "ai32_flags", "Analog Input Event - 32-bit"),
    (32, 2): (3, "ai16_flags", "Analog Input Event - 16-bit"),
    (32, 3): (11, "ai32_flags_time", "Analog Input Event - 32-bit with time"),
    (32, 4): (9, "ai16_flags_time", "Analog Input Event - 16-bit with time"),
    (32, 5): (5, "aif32_flags", "Analog Input Event - single-precision float"),
    (32, 6): (9, "aif64_flags", "Analog Input Event - double-precision float"),
    (32, 7): (11, "aif32_flags_time", "Analog Input Event - single-precision float with time"),
    (32, 8): (15, "aif64_flags_time", "Analog Input Event - double-precision float with time"),
    (34, 1): (2, "u16", "Analog Input Deadband - 16-bit"),
    (34, 2): (4, "u32", "Analog Input Deadband - 32-bit"),
    (34, 3): (4, "f32", "Analog Input Deadband - float"),
    (40, 1): (5, "ao32_flags", "Analog Output Status - 32-bit with flags"),
    (40, 2): (3, "ao16_flags", "Analog Output Status - 16-bit with flags"),
    (40, 3): (5, "aof32_flags", "Analog Output Status - single-precision float with flags"),
    (40, 4): (9, "aof64_flags", "Analog Output Status - double-precision float with flags"),
    (41, 1): (5, "aoc32", "Analog Output - 32-bit"),
    (41, 2): (3, "aoc16", "Analog Output - 16-bit"),
    (41, 3): (5, "aocf32", "Analog Output - single-precision float"),
    (41, 4): (9, "aocf64", "Analog Output - double-precision float"),
    (42, 1): (5, "ao32_flags", "Analog Output Event - 32-bit"),
    (42, 2): (3, "ao16_flags", "Analog Output Event - 16-bit"),
    (42, 3): (11, "ao32_flags_time", "Analog Output Event - 32-bit with time"),
    (42, 4): (9, "ao16_flags_time", "Analog Output Event - 16-bit with time"),
    (42, 5): (5, "aof32_flags", "Analog Output Event - single-precision float"),
    (42, 6): (9, "aof64_flags", "Analog Output Event - double-precision float"),
    (42, 7): (11, "aof32_flags_time", "Analog Output Event - single-precision float with time"),
    (42, 8): (15, "aof64_flags_time", "Analog Output Event - double-precision float with time"),
    (50, 1): (6, "time48", "Time and Date - absolute time"),
    (50, 3): (6, "time48", "Time and Date - absolute time at last recorded time"),
    (51, 1): (6, "cto", "Time and Date CTO - synchronized"),
    (51, 2): (6, "cto", "Time and Date CTO - unsynchronized"),
    (52, 1): (2, "delay_s", "Time Delay - coarse (seconds)"),
    (52, 2): (2, "delay_ms", "Time Delay - fine (milliseconds)"),
    (60, 1): (0, "none", "Class 0 data"),
    (60, 2): (0, "none", "Class 1 data"),
    (60, 3): (0, "none", "Class 2 data"),
    (60, 4): (0, "none", "Class 3 data"),
    (80, 1): ("b1", "bin_packed", "Internal Indications - packed"),
}

GROUP_NAMES = {
    0: "Device Attributes",
    1: "Binary Input",
    2: "Binary Input Event",
    3: "Double-bit Binary Input",
    4: "Double-bit Binary Input Event",
    10: "Binary Output",
    11: "Binary Output Event",
    12: "Binary Command (CROB)",
    13: "Binary Output Command Event",
    20: "Counter",
    21: "Frozen Counter",
    22: "Counter Event",
    23: "Frozen Counter Event",
    30: "Analog Input",
    32: "Analog Input Event",
    34: "Analog Input Deadband",
    40: "Analog Output Status",
    41: "Analog Output Command",
    42: "Analog Output Event",
    50: "Time and Date",
    51: "Time and Date CTO",
    52: "Time Delay",
    60: "Class Data",
    70: "File Control",
    80: "Internal Indications",
    110: "Octet String",
    111: "Octet String Event",
    120: "Authentication",
}

# category used when collecting points from a poll
CATEGORY = {
    1: "binary_inputs",
    2: "binary_input_events",
    3: "double_bit_inputs",
    4: "double_bit_input_events",
    10: "binary_outputs",
    11: "binary_output_events",
    12: "control_relay_output_blocks",
    13: "binary_command_events",
    20: "counters",
    21: "frozen_counters",
    22: "counter_events",
    23: "frozen_counter_events",
    30: "analog_inputs",
    32: "analog_input_events",
    34: "analog_deadbands",
    40: "analog_outputs",
    41: "analog_output_commands",
    42: "analog_output_events",
    50: "time",
    52: "time_delay",
    80: "internal_indications",
    110: "octet_strings",
    111: "octet_string_events",
}


def time48_to_iso(ms: int) -> str:
    try:
        return datetime.fromtimestamp(ms / 1000, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return f"invalid ({ms} ms)"


def _flags(b: int, names: list[str], skip_state: bool = True) -> list[str]:
    return [names[i] for i in range(8) if b >> i & 1 and not (skip_state and names[i] == "STATE") and names[i] != "RESERVED"]


def _t48(b: bytes) -> int:
    return int.from_bytes(b[:6], "little")


def decode_object(kind: str, data: bytes, cto: int | None = None) -> dict[str, Any]:
    """Decode one fixed-size object (not the packed kinds)."""
    p: dict[str, Any] = {}

    def fl(names: list[str], b: int) -> None:
        p["flags"] = _flags(b, names)
        p["online"] = bool(b & 1)

    if kind.startswith("bin_flags") or kind.startswith("bout_flags"):
        names = FLAGS_BOUT if kind.startswith("bout") else FLAGS_BINARY
        p["value"] = bool(data[0] & 0x80)
        fl(names, data[0])
    elif kind.startswith("dbl_flags"):
        p["value"] = DOUBLE_BIT[data[0] >> 6]
        fl(FLAGS_BINARY[:6] + ["RESERVED", "RESERVED"], data[0])
    elif kind.startswith("cmd_status"):
        p["value"] = bool(data[0] & 0x80)
        p["status"] = CONTROL_STATUS.get(data[0] & 0x7F, f"status {data[0] & 0x7F}")
    elif kind.startswith("cnt32"):
        if "flags" in kind:
            fl(FLAGS_COUNTER, data[0])
            p["value"] = struct.unpack_from("<I", data, 1)[0]
        else:
            p["value"] = struct.unpack_from("<I", data, 0)[0]
    elif kind.startswith("cnt16"):
        if "flags" in kind:
            fl(FLAGS_COUNTER, data[0])
            p["value"] = struct.unpack_from("<H", data, 1)[0]
        else:
            p["value"] = struct.unpack_from("<H", data, 0)[0]
    elif kind.startswith(("ai32", "ao32")):
        if "flags" in kind:
            fl(FLAGS_ANALOG, data[0])
            p["value"] = struct.unpack_from("<i", data, 1)[0]
        else:
            p["value"] = struct.unpack_from("<i", data, 0)[0]
    elif kind.startswith(("ai16", "ao16")):
        if "flags" in kind:
            fl(FLAGS_ANALOG, data[0])
            p["value"] = struct.unpack_from("<h", data, 1)[0]
        else:
            p["value"] = struct.unpack_from("<h", data, 0)[0]
    elif kind.startswith(("aif32", "aof32")):
        fl(FLAGS_ANALOG, data[0])
        p["value"] = struct.unpack_from("<f", data, 1)[0]
    elif kind.startswith(("aif64", "aof64")):
        fl(FLAGS_ANALOG, data[0])
        p["value"] = struct.unpack_from("<d", data, 1)[0]
    elif kind == "crob":
        code, count, on, off, status = struct.unpack("<BBIIB", data[:11])
        p.update(
            {
                "control_code": f"0x{code:02X}",
                "operation": CROB_OP.get(code & 0x0F, f"op {code & 0x0F}"),
                "trip_close": CROB_TCC[code >> 6],
                "clear": bool(code & 0x20),
                "count": count,
                "on_ms": on,
                "off_ms": off,
                "status": CONTROL_STATUS.get(status & 0x7F, f"status {status}"),
                "status_code": status & 0x7F,
            }
        )
    elif kind in ("aoc32", "aoc16", "aocf32", "aocf64"):
        fmt = {"aoc32": "<i", "aoc16": "<h", "aocf32": "<f", "aocf64": "<d"}[kind]
        n = struct.calcsize(fmt)
        p["value"] = struct.unpack_from(fmt, data, 0)[0]
        st = data[n] & 0x7F
        p["status"] = CONTROL_STATUS.get(st, f"status {st}")
        p["status_code"] = st
    elif kind == "time48":
        ms = _t48(data)
        p["value"] = time48_to_iso(ms)
        p["ms_since_epoch"] = ms
    elif kind == "cto":
        p["value"] = time48_to_iso(_t48(data))
    elif kind == "delay_s":
        p["value"] = struct.unpack("<H", data[:2])[0] * 1000
        p["unit"] = "ms"
    elif kind == "delay_ms":
        p["value"] = struct.unpack("<H", data[:2])[0]
        p["unit"] = "ms"
    elif kind == "u16":
        p["value"] = struct.unpack("<H", data[:2])[0]
    elif kind == "u32":
        p["value"] = struct.unpack("<I", data[:4])[0]
    elif kind == "f32":
        p["value"] = struct.unpack("<f", data[:4])[0]
    elif kind == "octets":
        p["value"] = data.hex(" ")
        txt = data.rstrip(b"\x00")
        if txt and all(32 <= c < 127 for c in txt):
            p["text"] = txt.decode("ascii")
    if kind.endswith("_time"):
        p["time"] = time48_to_iso(_t48(data[-6:]))
    elif kind.endswith("_reltime"):
        rel = struct.unpack("<H", data[-2:])[0]
        p["relative_ms"] = rel
        if cto is not None:
            p["time"] = time48_to_iso(cto + rel)
    return p


_RANGE_SIZES = {0: 1, 1: 2, 2: 4, 3: 1, 4: 2, 5: 4}
_COUNT_SIZES = {7: 1, 8: 2, 9: 4}
_PREFIX_SIZES = {0: 0, 1: 1, 2: 2, 3: 4}


def object_size(group: int, variation: int) -> Any:
    if (group, variation) in OBJECTS:
        return OBJECTS[(group, variation)][0]
    if group in (110, 111):
        return variation  # octet string: variation = length
    return None


def object_name(group: int, variation: int) -> str:
    if (group, variation) in OBJECTS:
        return OBJECTS[(group, variation)][2]
    if group in (110, 111):
        return f"{GROUP_NAMES[group]} - length {variation}"
    base = GROUP_NAMES.get(group, f"group {group}")
    return f"{base} - any variation" if variation == 0 else f"{base} var {variation}"


def parse_objects(data: bytes, with_data: bool = True) -> dict[str, Any]:
    """Parse object headers (and the objects after them when `with_data`).

    Returns {"objects": [header dicts with "points"], "note": "..."?}. Parsing stops at an
    object whose size is not known, with a note saying where."""
    out: list[dict[str, Any]] = []
    i = 0
    cto: int | None = None
    note = None
    while i < len(data):
        if len(data) - i < 3:
            note = f"{len(data) - i} trailing bytes do not form an object header"
            break
        g, v, q = data[i], data[i + 1], data[i + 2]
        i += 3
        prefix_code = (q >> 4) & 0x07
        range_code = q & 0x0F
        hdr: dict[str, Any] = {"group": g, "variation": v, "name": object_name(g, v), "qualifier": f"0x{q:02X}"}
        start = None
        count = 0
        try:
            if range_code in _RANGE_SIZES:
                n = _RANGE_SIZES[range_code]
                if len(data) < i + 2 * n:
                    raise IndexError
                start = int.from_bytes(data[i : i + n], "little")
                stop = int.from_bytes(data[i + n : i + 2 * n], "little")
                i += 2 * n
                if range_code >= 3:
                    hdr["virtual_address_range"] = True
                count = stop - start + 1
                hdr["range"] = [start, stop]
                if count < 0:
                    note = f"stop {stop} < start {start} in g{g}v{v}"
                    out.append(hdr)
                    break
            elif range_code == 6:
                hdr["range"] = "all"
            elif range_code in _COUNT_SIZES:
                n = _COUNT_SIZES[range_code]
                if len(data) < i + n:
                    raise IndexError
                count = int.from_bytes(data[i : i + n], "little")
                i += n
                hdr["count"] = count
            else:
                note = f"qualifier 0x{q:02X} (range code {range_code}) not supported; parsing stopped at g{g}v{v}"
                out.append(hdr)
                break
        except IndexError:
            note = f"object header g{g}v{v} truncated"
            out.append(hdr)
            break
        if prefix_code not in _PREFIX_SIZES:
            note = f"qualifier 0x{q:02X} (prefix code {prefix_code}) not supported; parsing stopped at g{g}v{v}"
            out.append(hdr)
            break
        out.append(hdr)
        if not with_data or range_code == 6 or g == 60:
            continue
        size = object_size(g, v)
        kind = OBJECTS.get((g, v), (None, "octets"))[1]
        if size is None:
            note = f"size of g{g}v{v} not known to this decoder; parsing stopped there ({len(data) - i} bytes left)"
            break
        psize = _PREFIX_SIZES[prefix_code]
        points: list[dict[str, Any]] = []
        if size in ("b1", "b2"):
            bits = 1 if size == "b1" else 2
            if psize:
                note = f"packed g{g}v{v} with index prefix is not valid DNP3; parsing stopped"
                break
            nbytes = (count * bits + 7) // 8
            blk = data[i : i + nbytes]
            if len(blk) < nbytes:
                note = f"g{g}v{v} data truncated"
                break
            i += nbytes
            base = start if start is not None else 0
            for k in range(count):
                bitpos = k * bits
                val = (blk[bitpos // 8] >> (bitpos % 8)) & ((1 << bits) - 1)
                pt: dict[str, Any] = {"index": base + k}
                if g == 80:
                    pt["value"] = bool(val)
                    names = IIN1 + IIN2
                    if 0 <= base + k < 16:
                        pt["name"] = names[base + k]
                elif bits == 1:
                    pt["value"] = bool(val)
                else:
                    pt["value"] = DOUBLE_BIT[val]
                points.append(pt)
        else:
            for k in range(count):
                if psize:
                    idx = int.from_bytes(data[i : i + psize], "little")
                    i += psize
                else:
                    idx = (start if start is not None else 0) + k
                obj = data[i : i + size]
                if len(obj) < size:
                    note = f"g{g}v{v} data truncated at index {idx}"
                    break
                i += size
                pt = {"index": idx, **decode_object(kind, obj, cto)}
                if kind == "cto":
                    cto = _t48(obj)
                points.append(pt)
            if note:
                hdr["points"] = points
                break
        hdr["points"] = points
    res: dict[str, Any] = {"objects": out}
    if note:
        res["note"] = note
    return res


_NO_DATA_FUNCS = {1, 7, 8, 9, 10, 11, 12, 13, 14, 20, 21, 23, 24}


def parse_apdu(apdu: bytes) -> dict[str, Any]:
    """Decode an application fragment (request or response)."""
    if len(apdu) < 2:
        raise Dnp3Error(f"application fragment too short: {apdu.hex(' ')}")
    ac, fc = apdu[0], apdu[1]
    out: dict[str, Any] = {
        "function": FUNCTIONS.get(fc, f"function {fc}"),
        "fc": fc,
        "seq": ac & 0x0F,
        "fir": bool(ac & 0x80),
        "fin": bool(ac & 0x40),
        "con": bool(ac & 0x20),
        "uns": bool(ac & 0x10),
    }
    body = apdu[2:]
    if fc >= 129:
        if len(body) < 2:
            raise Dnp3Error("response without IIN bytes")
        out["iin"] = decode_iin(body[0], body[1])
        body = body[2:]
        with_data = True
    else:
        with_data = fc not in _NO_DATA_FUNCS
    if body and fc != 0:
        out.update(parse_objects(body, with_data))
    elif fc != 0:
        out["objects"] = []
    return out


# --------------------------------------------------------------------------- request builders


def object_header(group: int, variation: int, qualifier: int, rng: bytes = b"") -> bytes:
    return bytes([group, variation, qualifier]) + rng


def read_class_objects(classes: list[int]) -> bytes:
    """Objects for READ of event/static classes. Order given = order in the request
    (integrity poll is class 1, 2, 3, then 0)."""
    out = b""
    for c in classes:
        if c not in (0, 1, 2, 3):
            raise ValueError("DNP3 classes are 0 (static), 1, 2 and 3 (events)")
        out += object_header(60, c + 1, 0x06)
    return out


def read_range_objects(group: int, variation: int = 0, start: int | None = None, stop: int | None = None) -> bytes:
    if start is None and stop is None:
        return object_header(group, variation, 0x06)
    start = start or 0
    stop = start if stop is None else stop
    if stop < start:
        raise ValueError("stop must be >= start")
    if stop <= 0xFF:
        return object_header(group, variation, 0x00, bytes([start, stop]))
    return object_header(group, variation, 0x01, struct.pack("<HH", start, stop))


def _indexed(group: int, variation: int, index: int, obj: bytes) -> bytes:
    if index <= 0xFF:
        return object_header(group, variation, 0x17, bytes([1, index])) + obj
    return object_header(group, variation, 0x28, struct.pack("<HH", 1, index)) + obj


def crob_objects(index: int, action: str = "latch_on", on_ms: int = 1000, off_ms: int = 0, count: int = 1) -> bytes:
    """Control Relay Output Block (g12v1) for one point. action: pulse_on, pulse_off,
    latch_on, latch_off, close (trip/close pair, pulse), trip, or a numeric control code."""
    code = CROB_ACTIONS.get(str(action).lower())
    if code is None:
        try:
            code = int(action, 0) if isinstance(action, str) else int(action)
        except ValueError:
            raise ValueError(f"unknown CROB action {action!r}; use one of {', '.join(CROB_ACTIONS)} or a numeric control code") from None
        if not 0 <= code <= 0xFF:
            raise ValueError("CROB control code must be 0..255")
    return _indexed(12, 1, index, struct.pack("<BBIIB", code, count, on_ms, off_ms, 0))


def analog_output_objects(index: int, value: float, variation: int = 0) -> bytes:
    """g41 analog output command. variation 1 int32, 2 int16, 3 float32, 4 float64;
    0 picks int16/int32 for whole numbers and float32 otherwise."""
    if variation == 0:
        if float(value).is_integer():
            variation = 2 if -32768 <= value <= 32767 else 1
        else:
            variation = 3
    fmt = {1: "<i", 2: "<h", 3: "<f", 4: "<d"}.get(variation)
    if not fmt:
        raise ValueError("g41 variation must be 1, 2, 3 or 4")
    v = int(value) if variation in (1, 2) else float(value)
    return _indexed(41, variation, index, struct.pack(fmt, v) + b"\x00")


def time_write_objects(ms_since_epoch: int) -> bytes:
    return object_header(50, 1, 0x07, b"\x01") + ms_since_epoch.to_bytes(6, "little")


def last_recorded_time_objects(ms_since_epoch: int) -> bytes:
    return object_header(50, 3, 0x07, b"\x01") + ms_since_epoch.to_bytes(6, "little")


def clear_restart_objects() -> bytes:
    """WRITE g80v1 index 7 (DEVICE_RESTART) = 0."""
    return object_header(80, 1, 0x00, bytes([7, 7])) + b"\x00"


def unsolicited_objects(classes: list[int]) -> bytes:
    out = b""
    for c in classes:
        if c not in (1, 2, 3):
            raise ValueError("unsolicited classes are 1, 2 and 3")
        out += object_header(60, c + 1, 0x06)
    return out


def apdu_request(fc: int, seq: int, objects: bytes = b"", uns: bool = False) -> bytes:
    return bytes([0xC0 | (0x10 if uns else 0) | (seq & 0x0F), fc]) + objects


# --------------------------------------------------------------------------- whole-frame decoding (offline)


def decode_stream(data: bytes) -> dict[str, Any]:
    """Decode a captured byte stream: link frames, reassembled fragments, application content."""
    buf = bytearray(data)
    frames, problems = extract_link_frames(buf)
    if buf:
        problems.append(f"{len(buf)} bytes at the end are an incomplete frame")
    reasm = Reassembler()
    out_frames = []
    for lf in frames:
        item: dict[str, Any] = {"hex": lf.raw.hex(" "), "link": lf.describe()}
        if lf.prm and lf.func in (3, 4) and lf.user:
            th = lf.user[0]
            item["transport"] = {"fir": bool(th & TP_FIR), "fin": bool(th & TP_FIN), "seq": th & 0x3F}
            frag = reasm.feed(lf.src, lf.user)
            if frag is not None:
                try:
                    item["application"] = parse_apdu(frag)
                except Dnp3Error as e:
                    item["application_error"] = str(e)
        out_frames.append(item)
    res: dict[str, Any] = {"frames": out_frames}
    if problems or reasm.problems:
        res["problems"] = problems + reasm.problems
    return res


def collect_points(fragments: list[dict[str, Any]]) -> dict[str, Any]:
    """Group the points of response fragments by category (binary_inputs, analog_inputs, ...)."""
    out: dict[str, list[dict[str, Any]]] = {}
    for frag in fragments:
        for obj in frag.get("objects", []):
            pts = obj.get("points")
            if not pts:
                continue
            cat = CATEGORY.get(obj["group"], f"group_{obj['group']}")
            for p in pts:
                out.setdefault(cat, []).append({**p, "object": f"g{obj['group']}v{obj['variation']}"})
    return out


# --------------------------------------------------------------------------- master


@dataclass
class _Pending:
    frags: deque = field(default_factory=deque)
    secondary: deque = field(default_factory=deque)


class Dnp3Master:
    """DNP3 master (client) over any Connection: TCP/serial streams or UDP datagrams.

    Link layer: unconfirmed user data by default (what nearly every TCP outstation
    expects); `link_confirmed=True` resets the link and uses CONFIRMED_USER_DATA with FCB,
    which some serial outstations require. Link-level requests from the outstation
    (REQUEST_LINK_STATUS keep-alives, RESET_LINK_STATES, confirmed data) are answered.
    Unsolicited responses that arrive while waiting are confirmed when they ask for it
    and kept in `unsolicited` for dnp3_listen.
    """

    def __init__(self, conn: "Connection", master: int = DEFAULT_MASTER, outstation: int = DEFAULT_OUTSTATION, timeout: float = 3.0, link_confirmed: bool = False):
        self.conn = conn
        self.master = master
        self.outstation = outstation
        self.timeout = timeout
        self.link_confirmed = link_confirmed
        self._buf = bytearray()
        self._tseq = 0
        self._aseq = 0
        self._fcb = True
        self._link_reset = False
        self._reasm = Reassembler()
        self._p = _Pending()
        self.unsolicited: deque[dict[str, Any]] = deque(maxlen=1000)
        self.problems: list[str] = []
        self.trace: list[dict[str, str]] = []

    # ---------------------------------------------------------------- low level
    @property
    def _framed(self) -> bool:
        return bool(self.conn.transport.framed)

    def _write(self, frame: bytes) -> None:
        self.trace.append({"tx": frame.hex(" ")})
        self.conn.write(frame)

    def _pump(self, wait: float) -> None:
        """Read whatever arrives within `wait` seconds and process it."""
        if self._framed:
            for f in self.conn.read_frames(timeout=wait):
                self._buf += f.data
        else:
            data = self.conn.read(timeout=wait, idle=0.005)
            self._buf += data
        frames, problems = extract_link_frames(self._buf)
        self.problems += problems
        for lf in frames:
            self._on_link_frame(lf)

    def _on_link_frame(self, lf: LinkFrame) -> None:
        if lf.dest != self.master and lf.dest < 0xFFFD:
            return  # our own echo on 2-wire RS-485, or traffic for another master
        self.trace.append({"rx": lf.raw.hex(" ")})
        if lf.prm:
            if lf.func == 9:  # REQUEST_LINK_STATUS -> LINK_STATUS
                self._write(link_frame(DIR | 11, lf.src, self.master))
            elif lf.func in (0, 2):  # reset / test link -> ACK
                self._write(link_frame(DIR | 0, lf.src, self.master))
            elif lf.func in (3, 4):
                if lf.func == 3:
                    self._write(link_frame(DIR | 0, lf.src, self.master))
                frag = self._reasm.feed(lf.src, lf.user)
                if self._reasm.problems:
                    self.problems += self._reasm.problems
                    self._reasm.problems = []
                if frag is not None:
                    try:
                        parsed = parse_apdu(frag)
                    except Dnp3Error as e:
                        self.problems.append(str(e))
                        return
                    parsed["_src"] = lf.src
                    parsed["_raw"] = frag
                    self._p.frags.append(parsed)
        else:
            self._p.secondary.append(lf)

    def _drain(self) -> None:
        self._pump(0.0)
        self._take_unsolicited()

    def _take_unsolicited(self) -> None:
        keep: deque = deque()
        while self._p.frags:
            f = self._p.frags.popleft()
            if f["fc"] == 130:
                self._handle_unsolicited(f)
            else:
                keep.append(f)
        self._p.frags = keep

    def _handle_unsolicited(self, f: dict[str, Any]) -> None:
        if f["con"]:
            self._send_apdu(apdu_request(0, f["seq"], uns=True))
        f = {k: v for k, v in f.items() if k != "_raw"}
        f["received_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        self.unsolicited.append(f)

    def _wait_secondary(self, src: int, timeout: float) -> LinkFrame | None:
        deadline = time.monotonic() + timeout
        while True:
            while self._p.secondary:
                lf = self._p.secondary.popleft()
                if lf.src == src:
                    return lf
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            self._pump(min(remaining, 0.05))

    def reset_link(self) -> None:
        self._p.secondary.clear()
        self._write(link_frame(DIR | PRM | 0, self.outstation, self.master))
        lf = self._wait_secondary(self.outstation, self.timeout)
        if lf is None:
            raise Dnp3Error(f"no ACK to RESET_LINK_STATES from outstation {self.outstation}: check the outstation address, master address and link settings")
        if lf.func != 0:
            raise Dnp3Error(f"outstation answered RESET_LINK_STATES with {LINK_SECONDARY.get(lf.func, lf.func)}")
        self._link_reset = True
        self._fcb = True

    def link_status(self, dest: int | None = None, timeout: float | None = None) -> dict[str, Any] | None:
        dest = self.outstation if dest is None else dest
        self._p.secondary.clear()
        self._write(link_frame(DIR | PRM | 9, dest, self.master))
        lf = self._wait_secondary(dest, self.timeout if timeout is None else timeout)
        if lf is None:
            return None
        return {"address": lf.src, "reply_to": lf.dest, **lf.describe()}

    def _send_apdu(self, apdu: bytes) -> None:
        segs, self._tseq = transport_segments(apdu, self._tseq)
        for seg in segs:
            if self.link_confirmed:
                if not self._link_reset:
                    self.reset_link()
                ctrl = DIR | PRM | FCV | (FCB if self._fcb else 0) | 3
                for attempt in range(2):
                    self._p.secondary.clear()
                    self._write(link_frame(ctrl, self.outstation, self.master, seg))
                    lf = self._wait_secondary(self.outstation, self.timeout)
                    if lf is not None and lf.func == 0:
                        break
                    if attempt == 1:
                        raise Dnp3Error("no link-layer ACK to CONFIRMED_USER_DATA; try link_confirmed=false or check addresses")
                self._fcb = not self._fcb
            else:
                self._write(link_frame(DIR | PRM | 4, self.outstation, self.master, seg))

    # ---------------------------------------------------------------- application
    def request(self, fc: int, objects: bytes = b"", timeout: float | None = None, expect_response: bool = True) -> list[dict[str, Any]]:
        """Send one request and return the response fragments (all of them, FIN last).
        Confirms fragments that ask for confirmation."""
        timeout = self.timeout if timeout is None else timeout
        self.trace = []
        self._drain()
        seq = self._aseq
        self._aseq = (self._aseq + 1) & 0x0F
        self._send_apdu(apdu_request(fc, seq, objects))
        if not expect_response:
            return []
        expect = seq
        responses: list[dict[str, Any]] = []
        deadline = time.monotonic() + timeout
        while True:
            while self._p.frags:
                f = self._p.frags.popleft()
                if f["fc"] == 130:
                    self._handle_unsolicited(f)
                    continue
                if f["fc"] != 129 or f["seq"] != expect:
                    self.problems.append(f"ignored {f['function']} seq {f['seq']} (waiting for RESPONSE seq {expect})")
                    continue
                if f["con"]:
                    self._send_apdu(apdu_request(0, f["seq"]))
                f.pop("_raw", None)
                responses.append(f)
                if f["fin"]:
                    return responses
                expect = (expect + 1) & 0x0F
                deadline = time.monotonic() + timeout
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            self._pump(min(remaining, 0.05))
        if responses:
            responses[-1]["incomplete"] = "final fragment (FIN) did not arrive"
            return responses
        raise Dnp3Error(
            f"no response from outstation {self.outstation} to {FUNCTIONS.get(fc, fc)} within {timeout}s "
            f"(master address {self.master}): check the outstation address (dnp3_scan), that this master address is allowed "
            "in the outstation, port 20000 / baud rate, and that no other master holds the TCP session"
        )

    def listen(self, seconds: float) -> list[dict[str, Any]]:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            self._pump(min(0.05, max(deadline - time.monotonic(), 0)))
            self._take_unsolicited()
        out = list(self.unsolicited)
        self.unsolicited.clear()
        return out

    def delay_measure(self) -> int:
        frags = self.request(23)
        for f in frags:
            for o in f.get("objects", []):
                if o["group"] == 52 and o.get("points"):
                    return int(o["points"][0]["value"])
        raise Dnp3Error("DELAY_MEASURE response carried no g52 time delay object")


def check_command_response(frags: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return the echoed command points; raise if the outstation refused the command."""
    pts: list[dict[str, Any]] = []
    for f in frags:
        iin = f.get("iin", {}).get("set", [])
        for bad in ("NO_FUNC_CODE_SUPPORT", "OBJECT_UNKNOWN", "PARAMETER_ERROR"):
            if bad in iin:
                raise Dnp3Error(f"outstation refused the command: IIN {bad} ({IIN_HINTS.get(bad, '')})")
        for o in f.get("objects", []):
            pts += o.get("points", [])
    for p in pts:
        if p.get("status_code", 0) != 0:
            raise Dnp3Error(f"command to index {p.get('index')} refused: {p.get('status')}")
    return pts
