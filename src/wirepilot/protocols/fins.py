"""Omron FINS over UDP (port 9600) and FINS/TCP (port 9600).

FINS frame (all multi-byte fields big-endian):

    ICF RSV GCT DNA DA1 DA2 SNA SA1 SA2 SID | MRC SRC | parameters...

* ICF 0x80 = command, response required; responses have bit 6 set (0xC0/0xC1).
* GCT gateway count, 0x02.
* DNA/SNA network (0 = local network), DA1/SA1 node number, DA2/SA2 unit (0 = CPU unit).
* SID service id, echoed in the response.
* A response carries MRC SRC, then the end code MRES SRES, then data.

UDP: DA1 is the PLC's FINS node number (with the default automatic address conversion it
is the last octet of the PLC's IP address). SA1 is our node number. CS/CJ Ethernet units set
to "automatic generation (static)" send the reply to the IP whose last octet is SA1 and to
UDP port 9600, so SA1 must be the last octet of this PC's IP and the local UDP port must be
9600 (open_udp local_port=9600). With "automatic (dynamic)" (the default on CJ2/CP1L-E/NX)
the reply goes back to the sender's IP and port.

FINS/TCP: every FINS frame is wrapped in ``"FINS" <length:4> <command:4> <error:4>``.
The client first sends a node address data send (command 0) with node 0 (= ask the PLC to
assign one), and the PLC answers (command 1) with the client and server node numbers, which
are then used as SA1 and DA1.

Memory area codes are those of CS/CJ/CP/NJ (CS/CJ mode). NJ/NX controllers answer FINS only
for variables mapped to CJ memory with an AT specification (or the "memory used for CJ-series
units" setting). The codes, commands and end codes follow the Omron FINS Commands Reference
Manual (W227) and the CS/CJ Ethernet manual (W421) as recalled from open implementations
(e.g. fins-udp libraries, Node-RED omron-fins); the frame layouts are tested against fixed
byte sequences built from those documents, not against a capture from a real PLC.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from . import ProtocolError

if TYPE_CHECKING:
    from ..connection import Connection

PORT = 9600

# area: (bit code, word code)
AREAS = {
    "CIO": (0x30, 0xB0),
    "W": (0x31, 0xB1),
    "H": (0x32, 0xB2),
    "A": (0x33, 0xB3),
    "D": (0x02, 0x82),
    "T": (0x09, 0x89),  # timer completion flag (bit) / present value (word)
    "C": (0x09, 0x89),  # counters: numbers offset by 0x8000 in the address
}
EM_BANK_BIT, EM_BANK_WORD = 0x20, 0xA0

AREA_ALIASES = {"CIO": "CIO", "": "CIO", "W": "W", "WR": "W", "H": "H", "HR": "H", "A": "A", "AR": "A", "D": "D", "DM": "D", "T": "T", "TIM": "T", "C": "C", "CNT": "C"}

TCP_ERRORS = {
    0x00: "normal",
    0x01: "the header is not 'FINS' (ASCII)",
    0x02: "data length too long",
    0x03: "command not supported",
    0x20: "all connections are in use",
    0x21: "the specified node is already connected",
    0x22: "attempt to access a protected node from an unspecified IP address",
    0x23: "the client FINS node address is out of range",
    0x24: "the same FINS node address is being used by the client and server",
    0x25: "all the node addresses available for allocation have been used",
}

END_CODES = {
    (0x00, 0x00): "normal completion",
    (0x00, 0x01): "service canceled",
    (0x01, 0x01): "local node not in network",
    (0x01, 0x02): "token timeout",
    (0x01, 0x03): "retries failed",
    (0x01, 0x04): "too many send frames",
    (0x01, 0x05): "node address range error",
    (0x01, 0x06): "node address duplication",
    (0x02, 0x01): "destination node not in network",
    (0x02, 0x02): "unit missing (no unit with that unit address)",
    (0x02, 0x03): "third node missing",
    (0x02, 0x04): "destination node busy",
    (0x02, 0x05): "response timeout",
    (0x03, 0x01): "communications controller error",
    (0x03, 0x02): "CPU unit error",
    (0x03, 0x03): "controller error",
    (0x03, 0x04): "unit number error",
    (0x04, 0x01): "undefined command",
    (0x04, 0x02): "not supported by model/version",
    (0x05, 0x01): "destination address setting error",
    (0x05, 0x02): "no routing tables",
    (0x05, 0x03): "routing table error",
    (0x05, 0x04): "too many relays",
    (0x10, 0x01): "command too long",
    (0x10, 0x02): "command too short",
    (0x10, 0x03): "elements/data don't match",
    (0x10, 0x04): "command format error",
    (0x10, 0x05): "header error",
    (0x11, 0x01): "area classification missing (memory area code not valid for this PLC)",
    (0x11, 0x02): "access size error",
    (0x11, 0x03): "address range error (start address out of range)",
    (0x11, 0x04): "address range exceeded (start + count beyond the area)",
    (0x11, 0x06): "program missing",
    (0x11, 0x09): "relational error",
    (0x11, 0x0A): "duplicate data access",
    (0x11, 0x0B): "response too long",
    (0x11, 0x0C): "parameter error",
    (0x20, 0x02): "protected",
    (0x20, 0x03): "table missing",
    (0x20, 0x04): "data missing",
    (0x20, 0x05): "program missing",
    (0x20, 0x06): "file missing",
    (0x20, 0x07): "data mismatch",
    (0x21, 0x01): "read-only",
    (0x21, 0x02): "protected (cannot write)",
    (0x21, 0x03): "cannot register",
    (0x21, 0x05): "program missing",
    (0x21, 0x06): "file missing",
    (0x21, 0x07): "file name already exists",
    (0x21, 0x08): "cannot change",
    (0x22, 0x01): "not possible during execution",
    (0x22, 0x02): "not possible while running",
    (0x22, 0x03): "wrong PLC mode (in PROGRAM mode)",
    (0x22, 0x04): "wrong PLC mode (in DEBUG mode)",
    (0x22, 0x05): "wrong PLC mode (in MONITOR mode)",
    (0x22, 0x06): "wrong PLC mode (in RUN mode)",
    (0x22, 0x07): "specified node not polling node",
    (0x22, 0x08): "step cannot be executed",
    (0x23, 0x01): "file device missing",
    (0x23, 0x02): "memory missing",
    (0x23, 0x03): "clock missing",
    (0x24, 0x01): "table missing",
    (0x25, 0x02): "memory error",
    (0x25, 0x03): "I/O setting error",
    (0x25, 0x04): "too many I/O points",
    (0x25, 0x05): "CPU bus error",
    (0x25, 0x06): "I/O duplication",
    (0x25, 0x07): "I/O bus error",
    (0x25, 0x09): "SYSMAC BUS/2 error",
    (0x25, 0x0A): "CPU bus unit error",
    (0x25, 0x0D): "SYSMAC BUS number duplication",
    (0x25, 0x0F): "memory error",
    (0x25, 0x10): "SYSMAC BUS terminator missing",
    (0x26, 0x01): "no protection",
    (0x26, 0x02): "incorrect password",
    (0x26, 0x04): "protected",
    (0x26, 0x05): "service already executing",
    (0x26, 0x06): "service stopped",
    (0x26, 0x07): "no execution right",
    (0x26, 0x08): "settings not complete",
    (0x26, 0x09): "necessary items not set",
    (0x26, 0x0A): "number already defined",
    (0x26, 0x0B): "error will not clear",
    (0x30, 0x01): "no access right",
    (0x40, 0x01): "service aborted",
}

END_HINTS = {
    0x01: "Check the FINS node numbers and the Ethernet unit settings.",
    0x02: "Check DA1 (PLC node number, normally the last IP octet) and DA2 (0 = CPU).",
    0x04: "The PLC does not know this command.",
    0x11: "Check the memory area and address against the PLC model's memory map.",
    0x21: "The area cannot be written (protected or read-only).",
    0x22: "The PLC mode does not allow this (switch to MONITOR/PROGRAM to write some areas).",
}

STATUS = {0x00: "stop", 0x01: "run", 0x80: "CPU on standby"}
MODES = {0x00: "PROGRAM", 0x02: "MONITOR", 0x04: "RUN"}


class FinsError(ProtocolError):
    def __init__(self, message: str, code: tuple[int, int] | None = None):
        super().__init__(message)
        self.code = code


def end_code_text(mres: int, sres: int) -> str:
    main, sub = mres & 0x7F, sres & 0x3F
    name = END_CODES.get((main, sub), "unknown end code")
    flags = []
    if mres & 0x80:
        flags.append("relay error (error in a gateway node)")
    if sres & 0x80:
        flags.append("non-fatal CPU error present")
    if sres & 0x40:
        flags.append("fatal CPU error present")
    hint = END_HINTS.get(main, "")
    return f"FINS end code {main:02X}{sub:02X} ({name})" + (f" [{'; '.join(flags)}]" if flags else "") + (f". {hint}" if hint else "")


# --------------------------------------------------------------------------- frames


@dataclass
class FinsNodes:
    dna: int = 0
    da1: int = 0
    da2: int = 0
    sna: int = 0
    sa1: int = 0
    sa2: int = 0
    gct: int = 0x02


def header(nodes: FinsNodes, sid: int, icf: int = 0x80) -> bytes:
    return bytes([icf, 0x00, nodes.gct, nodes.dna, nodes.da1, nodes.da2, nodes.sna, nodes.sa1, nodes.sa2, sid & 0xFF])


def command(nodes: FinsNodes, sid: int, mrc: int, src: int, params: bytes = b"") -> bytes:
    return header(nodes, sid) + bytes([mrc, src]) + params


@dataclass
class FinsResponse:
    icf: int
    sid: int
    mrc: int
    src: int
    mres: int
    sres: int
    data: bytes
    da1: int
    sa1: int

    @property
    def ok(self) -> bool:
        # Bits 7 of MRES and 6/7 of SRES are flags; 0x0040/0x0080 with normal main code still carry data.
        return (self.mres & 0x7F) == 0 and (self.sres & 0x3F) == 0


def parse_response(frame: bytes) -> FinsResponse:
    if len(frame) < 14:
        raise FinsError(f"FINS response too short ({len(frame)} bytes): {frame.hex(' ')}")
    if not frame[0] & 0x40:
        raise FinsError(f"not a FINS response (ICF 0x{frame[0]:02X} has no response bit): {frame[:16].hex(' ')}")
    return FinsResponse(frame[0], frame[9], frame[10], frame[11], frame[12], frame[13], frame[14:], frame[4], frame[7])


def tcp_wrap(command_code: int, payload: bytes = b"", error: int = 0) -> bytes:
    return b"FINS" + struct.pack(">III", 8 + len(payload), command_code, error) + payload


def tcp_node_request(client_node: int = 0) -> bytes:
    return tcp_wrap(0, struct.pack(">I", client_node))


def tcp_complete(buf: bytes) -> bool:
    return len(buf) >= 8 and len(buf) >= 8 + struct.unpack(">I", buf[4:8])[0]


def tcp_unwrap(buf: bytes) -> tuple[int, int, bytes]:
    if len(buf) < 16 or buf[:4] != b"FINS":
        raise FinsError(f"not a FINS/TCP frame (expected 'FINS' header): {buf[:20].hex(' ')}")
    ln, cmd, err = struct.unpack(">III", buf[4:16])
    return cmd, err, buf[16 : 8 + ln]


# --------------------------------------------------------------------------- addresses


@dataclass
class FinsAddress:
    area: str  # CIO W H A D T C E<bank>
    word: int
    bit: int | None
    text: str
    bank: int | None = None

    @property
    def code(self) -> int:
        if self.area == "E":
            assert self.bank is not None
            return (EM_BANK_BIT if self.bit is not None else EM_BANK_WORD) + self.bank
        b, w = AREAS[self.area]
        return b if self.bit is not None else w

    @property
    def wire_word(self) -> int:
        return self.word + 0x8000 if self.area == "C" else self.word


_RE = re.compile(r"^(CIO|DM|WR|HR|AR|TIM|CNT|D|W|H|A|T|C)?(\d+)(?:\.(\d{1,2}))?$")
_RE_EM = re.compile(r"^E([0-9A-F]{1,2})_(\d+)(?:\.(\d{1,2}))?$")


def parse_address(text: str) -> FinsAddress:
    """Parse CX-Programmer style addresses: D100, DM100, CIO0.05, 0.05, W10, W10.03, H5, A100,
    T0 (timer PV), C5 (counter PV), E0_100 (EM bank 0 word 100). Bits are 00..15 after a dot."""
    s = text.strip().upper().replace(" ", "")
    m = _RE_EM.match(s)
    if m:
        bank = int(m.group(1), 16)
        if bank > 0x18:
            raise ValueError(f"{text!r}: EM bank must be 0..18 hex")
        bit = int(m.group(3)) if m.group(3) is not None else None
        return _check(FinsAddress("E", int(m.group(2)), bit, text, bank))
    m = _RE.match(s)
    if not m:
        raise ValueError(f"cannot parse FINS address {text!r}. Examples: D100, CIO0.05, W10, W10.03, H5, A100, T0, C5, E0_100")
    area = AREA_ALIASES[m.group(1) or ""]
    bit = int(m.group(3)) if m.group(3) is not None else None
    return _check(FinsAddress(area, int(m.group(2)), bit, text))


def _check(a: FinsAddress) -> FinsAddress:
    if a.bit is not None and not 0 <= a.bit <= 15:
        raise ValueError(f"{a.text!r}: bit must be 00..15")
    if not 0 <= a.word <= 0xFFFF:
        raise ValueError(f"{a.text!r}: word address out of range")
    if a.area in ("T", "C") and a.bit is not None:
        raise ValueError(f"{a.text!r}: timers and counters are read as present values (T0, C0) without a bit")
    return a


def memory_read_params(code: int, word: int, bit: int, count: int) -> bytes:
    return struct.pack(">BHBH", code, word, bit, count)


# --------------------------------------------------------------------------- client


class FinsClient:
    """FINS client over a UDP connection (open_udp host 9600) or a TCP connection (open_tcp host 9600)."""

    def __init__(self, conn: "Connection", nodes: FinsNodes, timeout: float = 2.0, tcp: bool | None = None):
        self.conn = conn
        self.nodes = nodes
        self.timeout = timeout
        self.tcp = (conn.transport.kind == "tcp") if tcp is None else tcp
        self._sid = 0
        self.last: dict[str, Any] = {}
        self.handshake_done = False

    def tcp_handshake(self, client_node: int = 0) -> dict[str, int]:
        req = tcp_node_request(client_node)
        res = self.conn.transact(req, timeout=self.timeout, complete=tcp_complete, strip_echo=False)
        rx = res["rx"]
        self.last = {"tx": req.hex(" "), "rx": rx.hex(" "), "elapsed_ms": res["elapsed_ms"]}
        if not rx:
            raise FinsError(f"no reply to the FINS/TCP node address request within {self.timeout}s. Is FINS/TCP enabled on the Ethernet unit (port 9600)? Older units only speak FINS/UDP: use open_udp instead.")
        cmd, err, payload = tcp_unwrap(rx)
        if err:
            raise FinsError(f"FINS/TCP error 0x{err:X}: {TCP_ERRORS.get(err, 'unknown')}")
        if cmd != 1 or len(payload) < 8:
            raise FinsError(f"unexpected FINS/TCP reply command {cmd}: {rx.hex(' ')}")
        client, server = struct.unpack(">II", payload[:8])
        self.nodes.sa1 = client & 0xFF
        self.nodes.da1 = server & 0xFF
        self.handshake_done = True
        return {"client_node": client, "server_node": server}

    def request(self, mrc: int, src: int, params: bytes = b"", what: str = "") -> FinsResponse:
        what = what or f"command {mrc:02X}{src:02X}"
        self._sid = (self._sid + 1) & 0xFF
        sid = self._sid
        frame = command(self.nodes, sid, mrc, src, params)
        if self.tcp:
            if not self.handshake_done:
                self.tcp_handshake()
            wrapped = tcp_wrap(2, frame)
            res = self.conn.transact(wrapped, timeout=self.timeout, complete=tcp_complete, strip_echo=False)
            rx = res["rx"]
            self.last = {"tx": wrapped.hex(" "), "rx": rx.hex(" "), "elapsed_ms": res["elapsed_ms"]}
            if not rx:
                raise FinsError(f"no FINS/TCP reply to {what} within {self.timeout}s")
            cmd, err, payload = tcp_unwrap(rx)
            if err:
                raise FinsError(f"FINS/TCP error 0x{err:X}: {TCP_ERRORS.get(err, 'unknown')}")
            rsp = parse_response(payload)
        else:

            def match(f) -> bool:
                d = f.data
                return len(d) >= 12 and bool(d[0] & 0x40) and d[9] == sid and d[10] == mrc and d[11] == src

            f = self.conn.exchange_frame(frame, timeout=self.timeout, match=match)
            self.last = {"tx": frame.hex(" "), "rx": f.data.hex(" ") if f else ""}
            if f is None:
                raise FinsError(
                    f"no FINS/UDP reply to {what} within {self.timeout}s. Check: DA1 = PLC node number "
                    f"(now {self.nodes.da1}; usually the last IP octet), SA1 = our node number (now {self.nodes.sa1}), "
                    "and if the Ethernet unit uses static automatic address conversion, open the UDP connection with "
                    "local_port=9600 and set SA1 to the last octet of this PC's IP."
                )
            rsp = parse_response(f.data)
        if rsp.mrc != mrc or rsp.src != src:
            raise FinsError(f"reply is for command {rsp.mrc:02X}{rsp.src:02X}, expected {mrc:02X}{src:02X}")
        if not rsp.ok:
            raise FinsError(f"{what}: {end_code_text(rsp.mres, rsp.sres)}", (rsp.mres & 0x7F, rsp.sres & 0x3F))
        return rsp

    # ------------------------------------------------------------- commands
    def read_memory(self, addr: FinsAddress, count: int = 1) -> dict[str, Any]:
        if count < 1 or count > 999:
            raise ValueError("count must be 1..999 per request (FINS/UDP frames carry at most 999 words)")
        bit = addr.bit if addr.bit is not None else 0
        r = self.request(0x01, 0x01, memory_read_params(addr.code, addr.wire_word, bit, count), f"memory area read {addr.text}")
        if addr.bit is not None:
            vals = [bool(b & 1) for b in r.data[:count]]
            return {"bits": vals, "end_code_flags": f"{r.mres:02X}{r.sres:02X}"}
        words = list(struct.unpack(f">{len(r.data) // 2}H", r.data[: len(r.data) // 2 * 2]))[:count]
        return {"words": words, "end_code_flags": f"{r.mres:02X}{r.sres:02X}"}

    def write_memory(self, addr: FinsAddress, values: list[int]) -> None:
        if not values:
            raise ValueError("no values to write")
        bit = addr.bit if addr.bit is not None else 0
        if addr.bit is not None:
            data = bytes(1 if v else 0 for v in values)
        else:
            data = b"".join(struct.pack(">H", int(v) & 0xFFFF) for v in values)
        self.request(0x01, 0x02, memory_read_params(addr.code, addr.wire_word, bit, len(values)) + data, f"memory area write {addr.text}")

    def controller_data(self) -> dict[str, Any]:
        r = self.request(0x05, 0x01, b"", "controller data read")
        d = r.data
        out: dict[str, Any] = {"model": _text(d[0:20]), "version": _text(d[20:40])}
        if len(d) > 40:
            out["rest"] = d[40:].hex(" ")
        return out

    def controller_status(self) -> dict[str, Any]:
        r = self.request(0x06, 0x01, b"", "controller status read")
        d = r.data
        if len(d) < 2:
            raise FinsError(f"controller status reply too short: {d.hex(' ')}")
        out: dict[str, Any] = {
            "status": STATUS.get(d[0], f"0x{d[0]:02X}"),
            "mode": MODES.get(d[1], f"0x{d[1]:02X}"),
        }
        if len(d) >= 6:
            fatal, nonfatal = struct.unpack(">HH", d[2:6])
            out["fatal_error_flags"] = f"0x{fatal:04X}"
            out["non_fatal_error_flags"] = f"0x{nonfatal:04X}"
        if len(d) >= 10:
            out["fal_fals_number"] = struct.unpack(">H", d[8:10])[0]
        if len(d) > 10:
            out["error_message"] = _text(d[10:26])
        return out


def _text(b: bytes) -> str:
    return b.split(b"\x00")[0].decode("latin-1", "replace").strip()
