"""Telnet option negotiation (RFC 854, RFC 855) for consoles and serial device servers on TCP.

A telnet server mixes IAC (0xFF) command sequences into its output:
  IAC WILL/WONT/DO/DONT <option>   negotiation (251/252/253/254)
  IAC SB <option> ... IAC SE       subnegotiation (250 ... 240)
  IAC IAC                          a literal 0xFF data byte
  IAC <cmd>                        NOP, GA, AYT and friends (241-249)
Without answers, some servers wait or keep re-asking; without stripping, the text shows
junk bytes. TelnetSession filters incoming bytes into clean data and produces the answers.

Default policy refuses everything: DO x -> WONT x, WILL x -> DONT x. Options can be
accepted by name:
  accept_remote ("WILL" from the server we answer DO): ECHO, SGA (suppress go-ahead), BINARY
  accept_local  ("DO" from the server we answer WILL): NAWS (window size, RFC 1073),
                TTYPE (terminal type, RFC 1091), SGA, BINARY
Each option is answered once per state change, so negotiation cannot loop (RFC 854 rule).

Serial device servers with RFC 2217 (Telnet COM Port Control) do not need this module:
open them with open_serial("rfc2217://host:port"), which pyserial handles, including
remote baud/parity changes.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from . import ProtocolError

if TYPE_CHECKING:
    from ..connection import Connection

IAC, DONT, DO, WONT, WILL, SB, GA, EL, EC, AYT, AO, IP, BRK, DM, NOP, SE = 255, 254, 253, 252, 251, 250, 249, 248, 247, 246, 245, 244, 243, 242, 241, 240
CMD_NAMES = {DONT: "DONT", DO: "DO", WONT: "WONT", WILL: "WILL", SB: "SB", GA: "GA", EL: "EL", EC: "EC", AYT: "AYT", AO: "AO", IP: "IP", BRK: "BRK", DM: "DM", NOP: "NOP", SE: "SE"}
OPTIONS = {0: "BINARY", 1: "ECHO", 3: "SGA", 5: "STATUS", 6: "TIMING-MARK", 24: "TTYPE", 31: "NAWS", 32: "TSPEED", 33: "LFLOW", 34: "LINEMODE", 35: "XDISPLOC", 36: "ENVIRON", 39: "NEW-ENVIRON", 44: "COM-PORT-OPTION"}
OPTION_CODES = {v: k for k, v in OPTIONS.items()}
TTYPE_IS, TTYPE_SEND = 0, 1


class TelnetError(ProtocolError):
    pass


def opt_name(o: int) -> str:
    return OPTIONS.get(o, str(o))


def escape(data: bytes) -> bytes:
    """Double 0xFF bytes for sending."""
    return data.replace(b"\xff", b"\xff\xff")


def _codes(names: list[str] | None) -> set[int]:
    out = set()
    for n in names or []:
        key = str(n).upper()
        if key.isdigit():
            out.add(int(key))
        elif key in OPTION_CODES:
            out.add(OPTION_CODES[key])
        else:
            raise ValueError(f"unknown telnet option {n!r}; known: {', '.join(OPTION_CODES)}")
    return out


class TelnetSession:
    """Stateful filter for one connection (sequences may be split across reads)."""

    def __init__(self, accept_remote: list[str] | None = None, accept_local: list[str] | None = None, terminal_type: str = "VT100", window: tuple[int, int] = (80, 24)):
        self.accept_remote = _codes(accept_remote)
        self.accept_local = _codes(accept_local)
        self.terminal_type = terminal_type
        self.window = window
        self.remote: dict[int, bool] = {}  # options the server has enabled on its side
        self.local: dict[int, bool] = {}  # options we have enabled on our side
        self._state = "data"
        self._cmd = 0
        self._sb = bytearray()
        self._cr = False
        self.log: list[str] = []

    def _note(self, text: str) -> None:
        if len(self.log) < 200:
            self.log.append(text)

    def feed(self, data: bytes) -> tuple[bytes, bytes]:
        """Returns (clean data, bytes to send back to the server)."""
        out = bytearray()
        reply = bytearray()
        for b in data:
            st = self._state
            if st == "data":
                if b == IAC:
                    self._state = "iac"
                elif self._cr and b == 0:
                    pass  # CR NUL -> CR
                else:
                    out.append(b)
                self._cr = b == 13
            elif st == "iac":
                if b == IAC:
                    out.append(IAC)
                    self._state = "data"
                elif b in (WILL, WONT, DO, DONT):
                    self._cmd = b
                    self._state = "opt"
                elif b == SB:
                    self._sb.clear()
                    self._state = "sb"
                else:
                    self._note(f"server: IAC {CMD_NAMES.get(b, b)}")
                    self._state = "data"
            elif st == "opt":
                reply.extend(self._negotiate(self._cmd, b))
                self._state = "data"
            elif st == "sb":
                if b == IAC:
                    self._state = "sb_iac"
                else:
                    self._sb.append(b)
            elif st == "sb_iac":
                if b == SE:
                    reply.extend(self._subneg(bytes(self._sb)))
                    self._state = "data"
                elif b == IAC:
                    self._sb.append(IAC)
                    self._state = "sb"
                else:
                    self._sb.append(b)
                    self._state = "sb"
        return bytes(out), bytes(reply)

    def _negotiate(self, cmd: int, opt: int) -> bytes:
        self._note(f"server: {CMD_NAMES[cmd]} {opt_name(opt)}")
        ans = b""
        if cmd == WILL:
            want = opt in self.accept_remote
            if self.remote.get(opt) != want or opt not in self.remote:
                self.remote[opt] = want
                ans = bytes([IAC, DO if want else DONT, opt])
        elif cmd == WONT:
            if self.remote.get(opt, None) is not False:
                self.remote[opt] = False
                ans = bytes([IAC, DONT, opt])
        elif cmd == DO:
            want = opt in self.accept_local
            if self.local.get(opt) != want or opt not in self.local:
                self.local[opt] = want
                ans = bytes([IAC, WILL if want else WONT, opt])
                if want and opt == OPTION_CODES["NAWS"]:
                    ans += self._naws()
        elif cmd == DONT:
            if self.local.get(opt, None) is not False:
                self.local[opt] = False
                ans = bytes([IAC, WONT, opt])
        if ans:
            self._note(f"we: {CMD_NAMES[ans[1]]} {opt_name(opt)}")
        return ans

    def _naws(self) -> bytes:
        w, h = self.window
        body = escape(w.to_bytes(2, "big") + h.to_bytes(2, "big"))
        return bytes([IAC, SB, OPTION_CODES["NAWS"]]) + body + bytes([IAC, SE])

    def _subneg(self, sb: bytes) -> bytes:
        if not sb:
            return b""
        opt = sb[0]
        self._note(f"server: SB {opt_name(opt)} {sb[1:].hex(' ')}")
        if opt == OPTION_CODES["TTYPE"] and sb[1:2] == bytes([TTYPE_SEND]) and self.local.get(opt):
            self._note(f"we: SB TTYPE IS {self.terminal_type}")
            return bytes([IAC, SB, opt, TTYPE_IS]) + self.terminal_type.encode("ascii") + bytes([IAC, SE])
        return b""


def exchange(conn: "Connection", session: TelnetSession, text: str | None, line_ending: str = "\r\n", timeout: float = 2.0, until: str | None = None, idle: float = 0.3) -> dict[str, Any]:
    """Optionally send a line of text, then read, answer negotiation, return clean text."""
    if text is not None:
        conn.write(escape((text + line_ending).encode("utf-8")))
    clean = bytearray()
    replies = 0
    deadline = time.monotonic() + timeout
    last_data = time.monotonic()
    got_any = False
    stop = until.encode("utf-8") if until else None
    while time.monotonic() < deadline:
        chunk = conn.read(timeout=0.05)
        if chunk:
            got_any = True
            last_data = time.monotonic()
            data, reply = session.feed(chunk)
            if reply:
                conn.write(reply)
                replies += 1
            clean.extend(data)
            if stop and stop in clean:
                break
        elif got_any and time.monotonic() - last_data >= idle and not stop:
            break
    out_text = clean.decode("utf-8", "replace")
    return {"text": out_text, "negotiation_replies_sent": replies}
