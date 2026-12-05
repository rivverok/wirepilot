"""Legacy serial PLC / drive protocols against fake slaves (no hardware).

Each fake is a Transport that answers like the device would. Known frames from vendor
manuals and open-source implementations are checked literally where available:
  Omron W342 / Host Link docs:   "@00RD0000000157*\\r", "@00MS5E*\\r"
  libnodave (nodave.c) PPI:       68 1B 1B 68 02 00 6C 32 01 ... 84 00 00 00 FCS 16, poll 10 02 00 5C 5E 16
  Danfoss FC 300 design guide:    PKE E19E (write 4-14, word, RAM+EEPROM), PKE 1155 (read 3-41)
  Mitsubishi FR inverter manual:  ENQ "01E1107AD" sum "F4", STX "011770" ETX sum "30"
"""

from __future__ import annotations

import struct
import threading
import time
from collections import deque

import pytest

from wirepilot.checksums import xor8
from wirepilot.connection import Connection, ConnectionManager
from wirepilot.protocols import danfoss_fc, fxport, hostlink, j1708, mitsu_inverter, ppi, siemens3964r
from wirepilot.tools import ToolFailure, build_toolbox
from wirepilot.transports.base import Frame, Transport

# ----------------------------------------------------------------------------- fakes


class FakeSlave(Transport):
    kind = "fake"

    def __init__(self, framing: str = "8N1", echo: bool = False):
        self.echo = echo
        self.framing = framing
        self._rx: deque[bytes] = deque()
        self._in = bytearray()
        self._open = False
        self._lock = threading.Lock()
        self.received: list[bytes] = []

    def open(self):
        self._open = True

    def close(self):
        self._open = False

    @property
    def is_open(self):
        return self._open

    def write(self, data, **meta):
        with self._lock:
            self.received.append(bytes(data))
            if self.echo:
                self._rx.append(bytes(data))
            self._in.extend(data)
            out = self.handle()
            if out:
                self._rx.append(out)

    def emit(self, data: bytes):
        with self._lock:
            self._rx.append(data)

    def handle(self) -> bytes:
        raise NotImplementedError

    def read(self, timeout):
        deadline = time.monotonic() + timeout
        while True:
            with self._lock:
                if self._rx:
                    d = b"".join(self._rx)
                    self._rx.clear()
                    return [Frame(d)]
            if time.monotonic() >= deadline:
                return []
            time.sleep(0.001)

    def describe(self):
        return {"kind": "fake", "port": f"fake:{type(self).__name__}", "baudrate": 9600, "framing": self.framing}

    def configure(self, **settings):
        return self.describe()


@pytest.fixture
def mgr():
    m = ConnectionManager()
    tb = build_toolbox(m)

    def attach(transport: Transport) -> str:
        cid = f"fake{len(m._conns) + 1}"
        c = Connection(cid, transport)
        c.start()
        m._conns[cid] = c  # test-only: register without make_transport
        return cid

    yield tb, attach
    m.close_all()


# ----------------------------------------------------------------------------- Omron Host Link


class FakeOmron(FakeSlave):
    """Host Link C-mode + FINS (FA) slave, unit 0. Splits long replies like the PLC
    (first frame 30 words, then 31 words per frame) and accepts multi-frame commands."""

    def __init__(self, unit=0, echo=False, fins_end_code=True):
        super().__init__("7E2", echo)
        self.unit = unit
        self.mem = {"RD": {i: i * 3 for i in range(2000)}, "RR": {i: 0 for i in range(2000)}, "RH": {i: 0x100 + i for i in range(512)}, "RJ": {}, "RL": {}, "RC": {}}
        self.pending: list[bytes] = []
        self.parts: list[str] = []
        self.mode = 0x02
        self.fins_end_code = fins_end_code
        self.multi_frame_commands = 0

    @staticmethod
    def _frames(head: str, data: str) -> list[bytes]:
        first, rest = data[:120], data[120:]
        chunks = [head + first] + [rest[i : i + 124] for i in range(0, len(rest), 124)]
        out = []
        for i, ch in enumerate(chunks):
            last = i == len(chunks) - 1
            out.append((ch + hostlink.fcs(ch) + ("*\r" if last else "\r")).encode())
        return out

    def handle(self):
        out = b""
        while b"\r" in self._in:
            i = self._in.index(b"\r")
            raw = bytes(self._in[: i + 1])
            del self._in[: i + 1]
            if raw == b"\r":
                if self.pending:
                    out += self.pending.pop(0)
                continue
            s = raw.decode()
            last = s.endswith("*\r")
            body, got = (s[:-4], s[-4:-2]) if last else (s[:-3], s[-3:-1])
            assert hostlink.fcs(body) == got, raw
            self.parts.append(body)
            if not last:
                self.multi_frame_commands += 1
                out += b"\r"
                continue
            full = "".join(self.parts)
            self.parts = []
            frames = self.respond(full)
            out += frames[0]
            self.pending = frames[1:]
        return out

    def respond(self, s: str) -> list[bytes]:
        unit, hdr, text = s[1:3], s[3:5], s[5:]
        head = f"@{unit}{hdr}"
        if int(unit) != self.unit:
            return [b""]
        if hdr in ("RD", "RR", "RH", "RL", "RJ", "RC"):
            a, n = int(text[:4]), int(text[4:8])
            if a + n > 2000:
                return self._frames(head + "15", "")
            return self._frames(head + "00", "".join(f"{self.mem[hdr].get(a + k, 0):04X}" for k in range(n)))
        if hdr in ("WD", "WR", "WH", "WL", "WJ", "WC"):
            area = "R" + hdr[1]
            a = int(text[:4])
            d = text[4:]
            for k in range(len(d) // 4):
                self.mem[area][a + k] = int(d[4 * k : 4 * k + 4], 16)
            return self._frames(head + "00", "")
        if hdr == "MS":
            return self._frames(head + "00", f"{self.mode:02X}00")
        if hdr == "SC":
            self.mode = {0: 0x00, 2: 0x03, 3: 0x02}[int(text, 16)]
            return self._frames(head + "00", "")
        if hdr == "TS":
            return self._frames(head, text)
        if hdr == "FA":
            return self._frames(head, self.fins(text))
        return self._frames(f"@{unit}IC", "")

    def fins(self, text: str) -> str:
        hdr = text[1:9]  # ICF DA2 SA2 SID after the 1-digit wait
        assert hdr == "00000000"
        cmd = bytes.fromhex(text[9:])
        pre = ("00" if self.fins_end_code else "") + "40000000"
        code = cmd[:2].hex().upper()
        if cmd[:2] == b"\x01\x01":
            area, addr, _bit, n = cmd[2], *struct.unpack(">HBH", cmd[3:8])
            if area != 0x82:
                return pre + code + "1101"
            return pre + code + "0000" + "".join(f"{self.mem['RD'].get(addr + k, 0):04X}" for k in range(n))
        if cmd[:2] == b"\x01\x02":
            addr, _bit, n = struct.unpack(">HBH", cmd[3:8])
            for k in range(n):
                self.mem["RD"][addr + k] = struct.unpack(">H", cmd[8 + 2 * k : 10 + 2 * k])[0]
            return pre + code + "0000"
        if cmd[:2] == b"\x06\x01":
            return pre + code + "0000" + "0104" + "0000" + "0000" + "00" + "00" + "0000" + "".ljust(32, "0")
        if cmd[:2] == b"\x05\x01":
            return pre + code + "0000" + b"CJ1M-CPU12".ljust(20, b" ").hex().upper() + b"03.00".ljust(20, b" ").hex().upper()
        return pre + code + "0401"


def test_hostlink_known_frames():
    assert hostlink.build_frame(0, "RD", "00000001") == b"@00RD0000000157*\r"
    assert hostlink.build_frame(0, "MS") == b"@00MS5E*\r"
    assert hostlink.check_frame(b"@00RD00000A5B*\r".replace(b"5B", hostlink.fcs("@00RD00000A").encode())) == ("@00RD00000A", True)
    with pytest.raises(hostlink.HostLinkError, match="FCS mismatch"):
        hostlink.check_frame(b"@00RD0000000A00*\r")


def test_hostlink_read_write_multiframe(mgr):
    tb, attach = mgr
    fake = FakeOmron()
    c = attach(fake)
    assert tb["hostlink_read"](c, "DM", 10, 3)["values"] == [30, 33, 36]
    r = tb["hostlink_read"](c, "DM", 0, 100)  # 100 words: 4 response frames
    assert r["values"] == [i * 3 for i in range(100)]
    assert tb["hostlink_read"](c, "HR", 5, 1)["values"] == [0x105]
    vals = list(range(1000, 1070))  # 70 words: multi-frame command
    tb["hostlink_write"](c, "DM", 500, vals)
    assert fake.multi_frame_commands == 2
    assert tb["hostlink_read"](c, "DM", 500, 70)["values"] == vals
    with pytest.raises(ToolFailure, match="entry number data error"):
        tb["hostlink_read"](c, "DM", 1999, 5)
    with pytest.raises(ToolFailure, match="IC"):
        tb["hostlink_command"](c, "ZZ")


def test_hostlink_status_mode_test_and_echo(mgr):
    tb, attach = mgr
    fake = FakeOmron(echo=True)  # 2-wire RS-485 style echo
    c = attach(fake)
    st = tb["hostlink_status"](c)
    assert st["mode_guess"] == "RUN" and st["status_word"] == "0x0200"
    with pytest.raises(ToolFailure, match="confirm"):
        tb["hostlink_set_mode"](c, "PROGRAM")
    tb["hostlink_set_mode"](c, "PROGRAM", confirm=True)
    assert tb["hostlink_status"](c)["mode_guess"] == "PROGRAM"
    assert tb["hostlink_test"](c, "HELLO")["ok"]
    assert tb["hostlink_read"](c, "DM", 0, 40)["values"][-1] == 39 * 3


@pytest.mark.parametrize("with_end_code", [True, False])
def test_hostlink_fins(mgr, with_end_code):
    tb, attach = mgr
    c = attach(FakeOmron(fins_end_code=with_end_code))
    assert tb["hostlink_fins_read"](c, "DM", 7, 2)["values"] == [21, 24]
    tb["hostlink_fins_write"](c, "DM", 7, [0xBEEF])
    assert tb["hostlink_read"](c, "DM", 7, 1)["values"] == [0xBEEF]
    st = tb["hostlink_fins_status"](c)
    assert st["status"]["mode"] == "RUN" and st["status"]["status"] == "run"
    assert st["controller"]["model"] == "CJ1M-CPU12"
    with pytest.raises(ToolFailure, match="area classification missing"):
        tb["hostlink_fins_read"](c, "HR", 0, 1)


def test_hostlink_no_reply_message(mgr):
    tb, attach = mgr
    c = attach(FakeOmron(unit=5))
    with pytest.raises(ToolFailure, match="7E2"):
        tb["hostlink_read"](c, "DM", 0, 1, unit=0, timeout=0.2)


# ----------------------------------------------------------------------------- Mitsubishi FX


class FakeFX(FakeSlave):
    """FX programming port: byte memory, force via bit addresses mapped onto the same bytes."""

    BIT_MAP = [(0x0000, 0x0000), (0x0400, 0x0080), (0x0500, 0x00A0), (0x0600, 0x00C0), (0x0800, 0x0100), (0x0E00, 0x01C0), (0x0F00, 0x01E0)]

    def __init__(self, echo=False):
        super().__init__("7E1", echo)
        self.mem = bytearray(0x10000)
        struct.pack_into("<H", self.mem, 0x1000, 0x1234)  # D0
        struct.pack_into("<H", self.mem, 0x1002, 0x5678)  # D1
        self.mem[0x0080] = 0b0000_0101  # X0, X2 on

    def _bit_to_byte(self, a):
        for base, byte_base in reversed(self.BIT_MAP):
            if a >= base:
                n = a - base
                return byte_base + n // 8, n % 8
        raise AssertionError(a)

    def handle(self):
        out = b""
        while self._in:
            if self._in[0] == fxport.ENQ:
                del self._in[0]
                out += bytes([fxport.ACK])
                continue
            if self._in[0] != fxport.STX or fxport.ETX not in self._in:
                return out
            e = self._in.index(fxport.ETX)
            if len(self._in) < e + 3:
                return out
            raw = bytes(self._in[: e + 3])
            del self._in[: e + 3]
            body = raw[1 : e + 1]
            if fxport.fx_sum(body) != raw[e + 1 : e + 3]:
                out += bytes([fxport.NAK])
                continue
            s = body[:-1].decode()
            if s.startswith("E00") or s.startswith("E10"):
                cmd, s = s[1], s[3:]
            else:
                cmd, s = s[0], s[1:]
            if cmd == "0":
                a, n = int(s[:4], 16), int(s[4:6], 16)
                out += fxport.frame("", self.mem[a : a + n].hex().upper())
            elif cmd == "1":
                a, n = int(s[:4], 16), int(s[4:6], 16)
                self.mem[a : a + n] = bytes.fromhex(s[6 : 6 + 2 * n])
                out += bytes([fxport.ACK])
            elif cmd in "78":
                a = int(s[2:4] + s[0:2], 16)  # low byte first on the wire
                byte, bit = self._bit_to_byte(a)
                if cmd == "7":
                    self.mem[byte] |= 1 << bit
                else:
                    self.mem[byte] &= ~(1 << bit) & 0xFF
                out += bytes([fxport.ACK])
            else:
                out += bytes([fxport.NAK])
        return out


def test_fx_addresses():
    assert fxport.byte_address("D0") == (0x1000, True, False)
    assert fxport.byte_address("D8000") == (0x0E00, True, False)
    assert fxport.byte_address("D2000") == (0x4000 + 4000, True, True)
    assert fxport.byte_address("X17")[0] == 0x0081  # X17 octal = 15 -> byte 1
    assert fxport.byte_address("M8002")[0] == 0x01E0
    assert fxport.bit_address("Y0") == 0x0500
    assert fxport.bit_address("M8000") == 0x0F00
    assert fxport.force_frame(0x0500, True)[1:6] == b"70005"  # Y0 force ON: address low byte first
    with pytest.raises(ValueError, match="octal"):
        fxport.parse_device("X8")
    # sum = low byte of the character sum after STX through ETX
    assert fxport.read_frame(0x1000, 2) == b"\x02" + b"0100002" + b"\x03" + fxport.fx_sum(b"0100002\x03")


def test_fx_programming_port(mgr):
    tb, attach = mgr
    fake = FakeFX()
    c = attach(fake)
    assert tb["fx_enq"](c)["ack"]
    assert tb["fx_read"](c, "D0", 2)["values"] == [0x1234, 0x5678]
    assert tb["fx_read"](c, "X0", 3)["bits"] == [1, 0, 1]
    tb["fx_write"](c, "D100", [4321, 65535])
    assert tb["fx_read"](c, "D100", 2)["values"] == [4321, 65535]
    tb["fx_write"](c, "D3000", [7])  # extended E10 / E00
    assert tb["fx_read"](c, "D3000")["values"] == [7]
    with pytest.raises(ToolFailure, match="confirm"):
        tb["fx_force"](c, "Y5", True)
    tb["fx_force"](c, "Y5", True, confirm=True)
    tb["fx_force"](c, "M10", True, confirm=True)
    assert tb["fx_read"](c, "Y0", 8)["bits"] == [0, 0, 0, 0, 0, 1, 0, 0]
    assert tb["fx_read"](c, "M8", 4)["bits"] == [0, 0, 1, 0]
    tb["fx_force"](c, "Y5", False, confirm=True)
    assert tb["fx_read"](c, "Y5")["bits"] == [0]


class FakeFXLink(FakeSlave):
    """Computer link format 1/4 slave, station 3."""

    def __init__(self, station=3, fmt=1):
        super().__init__("7E1")
        self.station, self.fmt = station, fmt
        self.words = {"D0100": 11, "D0101": 22}
        self.bits: dict[str, int] = {"M0010": 1, "M0012": 1}

    @staticmethod
    def _dev(name: str, k: int) -> str:
        m = len(name) - 4 if name[1].isdigit() else 2
        return name[:m] + str(int(name[m:]) + k).zfill(5 - m)

    def handle(self):
        raw = bytes(self._in)
        self._in.clear()
        term = b"\r\n" if self.fmt == 4 else b""
        r = raw.rstrip(b"\r\n")
        assert r[0] == fxport.ENQ
        body, got = r[1:-2], r[-2:]
        st = body[:2].decode()
        if int(st, 16) != self.station:
            return b""
        if fxport.fx_sum(body) != got:
            return bytes([fxport.NAK]) + f"{st}FF02".encode() + term
        s = body.decode()
        cmd, chars = s[4:6], s[7:]
        dev, n = chars[:5], int(chars[5:7], 16)
        if cmd == "WR":
            data = "".join(f"{self.words.get(self._dev(dev, k), 0):04X}" for k in range(n))
        elif cmd == "BR":
            data = "".join(str(self.bits.get(self._dev(dev, k), 0)) for k in range(n))
        elif cmd == "WW":
            for k in range(n):
                self.words[self._dev(dev, k)] = int(chars[7 + 4 * k : 11 + 4 * k], 16)
            return bytes([fxport.ACK]) + f"{st}FF".encode() + term
        elif cmd == "BW":
            for k in range(n):
                self.bits[self._dev(dev, k)] = int(chars[7 + k])
            return bytes([fxport.ACK]) + f"{st}FF".encode() + term
        else:
            return bytes([fxport.NAK]) + f"{st}FF06".encode() + term
        payload = f"{st}FF{data}".encode() + bytes([fxport.ETX])
        return bytes([fxport.STX]) + payload + fxport.fx_sum(payload) + term


@pytest.mark.parametrize("fmt", [1, 4])
def test_fx_computer_link(mgr, fmt):
    tb, attach = mgr
    c = attach(FakeFXLink(fmt=fmt))
    assert fxport.link_device("D100") == "D0100" and fxport.link_device("TN5") == "TN005"
    assert fxport.link_frame(0, "BR", "X004005", wait=3) == b"\x0500FFBR3X004005" + fxport.fx_sum(b"00FFBR3X004005")
    assert tb["fx_link_read"](c, "D100", 2, station=3, format=fmt)["values"] == [11, 22]
    assert tb["fx_link_read"](c, "M10", 3, station=3, bits=True, format=fmt)["bits"] == [1, 0, 1]
    tb["fx_link_write"](c, "D200", [5, 6], station=3, format=fmt)
    assert tb["fx_link_read"](c, "D200", 2, station=3, format=fmt)["values"] == [5, 6]
    tb["fx_link_write"](c, "Y0", [1, 1], station=3, bits=True, format=fmt)
    assert tb["fx_link_read"](c, "Y0", 2, station=3, bits=True, format=fmt)["bits"] == [1, 1]
    with pytest.raises(ToolFailure, match="no reply"):
        tb["fx_link_read"](c, "D100", 1, station=4, format=fmt, timeout=0.2)


def test_fx_link_nak_parsed():
    with pytest.raises(fxport.FxError, match="sum check error"):
        fxport.parse_link_reply(b"\x1500FF02", 0)


# ----------------------------------------------------------------------------- Mitsubishi inverter


class FakeInverter(FakeSlave):
    def __init__(self, station=1, echo=False):
        super().__init__("8E2", echo)
        self.station = station
        self.regs = {"6F": 6000, "70": 150, "71": 3600, "7B": 0x0000, "6D": 5000}
        self.status = 0x03  # running forward
        self.run = 0

    def handle(self):
        out = b""
        while b"\r" in self._in:
            i = self._in.index(b"\r")
            raw = bytes(self._in[:i])
            del self._in[: i + 1]
            if raw[:1] in (bytes([mitsu_inverter.ACK]), bytes([mitsu_inverter.NAK])):
                continue  # computer's confirmation after a read
            assert raw[0] == mitsu_inverter.ENQ
            s = raw[1:].decode()
            body, got = s[:-2], s[-2:]
            st = body[:2]
            if int(st, 16) != self.station:
                continue
            if mitsu_inverter.sum_check(body) != got:
                out += bytes([mitsu_inverter.NAK]) + f"{st}2".encode() + b"\r"
                continue
            code, data = body[2:4], body[5:]
            if not data:  # read
                if code == "7A":
                    d = f"{self.status:02X}"
                elif code in self.regs:
                    d = f"{self.regs[code]:04X}"
                else:
                    out += bytes([mitsu_inverter.NAK]) + f"{st}B".encode() + b"\r"
                    continue
                payload = st + d
                out += bytes([mitsu_inverter.STX]) + payload.encode() + bytes([mitsu_inverter.ETX]) + mitsu_inverter.sum_check(payload).encode() + b"\r"
            else:
                if self.regs["7B"] != 0:
                    out += bytes([mitsu_inverter.NAK]) + f"{st}A".encode() + b"\r"
                    continue
                if code == "FA":
                    self.run = int(data, 16)
                elif code in ("ED", "EE"):
                    self.regs["6D"] = int(data, 16)
                elif code == "FB":
                    self.regs["7B"] = int(data, 16)
                out += bytes([mitsu_inverter.ACK]) + st.encode() + b"\r"
        return out


def test_mitsu_inverter_manual_examples():
    assert mitsu_inverter.build_write(1, "E1", 0x07AD, wait=1, cr_lf=0) == b"\x0501E1107ADF4"
    assert mitsu_inverter.parse_reply(b"\x02011770\x0330\r", 1) == {"data": "1770", "value": 6000}
    with pytest.raises(mitsu_inverter.MitsuInverterError, match="mode error"):
        mitsu_inverter.parse_reply(b"\x1501A\r", 1)


def test_mitsu_inverter_tools(mgr):
    tb, attach = mgr
    fake = FakeInverter(echo=True)
    c = attach(fake)
    assert tb["mitsu_inv_read"](c, "6F", station=1)["value"] == 6000
    st = tb["mitsu_inv_status"](c, station=1)
    assert st["output_frequency_hz"] == 60.0 and st["output_current_a"] == 1.5 and st["output_voltage_v"] == 360.0
    assert "forward running" in st["status"] and st["operation_mode"].startswith("NET")
    tb["mitsu_inv_set_frequency"](c, 45.5, station=1)
    assert fake.regs["6D"] == 4550
    with pytest.raises(ToolFailure, match="confirm"):
        tb["mitsu_inv_run"](c, "forward", station=1)
    tb["mitsu_inv_run"](c, "forward", station=1, confirm=True)
    assert fake.run == 0x02
    fake.regs["7B"] = 1  # external mode: writes refused
    with pytest.raises(ToolFailure, match="mode error"):
        tb["mitsu_inv_write"](c, "ED", 1000, station=1)
    with pytest.raises(ToolFailure, match="instruction code error"):
        tb["mitsu_inv_read"](c, "99", station=1)


# ----------------------------------------------------------------------------- Siemens 3964R / RK 512


class Fake3964R(FakeSlave):
    """3964R partner with RK 512 on top: high priority, DB memory {db: bytearray}."""

    def __init__(self, conflict_first=False):
        super().__init__("8E1")
        self.state = "idle"
        self.buf = bytearray()
        self.dbs = {10: bytearray(range(0, 256))}
        self.outgoing: list[bytes] = []
        self.conflict_first = conflict_first
        self.telegrams: list[bytes] = []
        self.conflict_telegram = b"\x01\x10\x02PARTNER"

    def _start_send(self, tel: bytes) -> bytes:
        self.outgoing.append(tel)
        self.state = "wait_dle"
        return bytes([siemens3964r.STX])

    def handle(self):
        out = b""
        while self._in:
            b = self._in.pop(0)
            if self.state == "idle":
                if b == siemens3964r.STX:
                    if self.conflict_first:
                        self.conflict_first = False
                        out += self._start_send(self.conflict_telegram)  # we have priority: ignore their STX
                        continue
                    self.state = "recv"
                    self.buf.clear()
                    out += bytes([siemens3964r.DLE])
            elif self.state == "recv":
                self.buf.append(b)
                raw = bytes(self.buf)
                if len(raw) >= 3 and raw[-3] == siemens3964r.DLE and raw[-2] == siemens3964r.ETX:
                    k, run = len(raw) - 3, 0
                    while k >= 0 and raw[k] == siemens3964r.DLE:
                        run += 1
                        k -= 1
                    if run % 2 == 1:
                        tel = siemens3964r.unstuff_telegram(raw)
                        self.telegrams.append(tel)
                        self.state = "idle"
                        out += bytes([siemens3964r.DLE])
                        reaction = self.rk512(tel)
                        if reaction is not None:
                            out += self._start_send(reaction)
            elif self.state == "wait_dle":
                if b == siemens3964r.DLE:
                    out += siemens3964r.telegram_body(self.outgoing[0])
                    self.state = "wait_ack"
            elif self.state == "wait_ack":
                if b == siemens3964r.DLE:
                    self.outgoing.pop(0)
                    self.state = "idle"
        return out

    def rk512(self, tel: bytes) -> bytes | None:
        if len(tel) < 10 or tel[:2] != b"\x00\x00":
            return None
        cmd, typ, db, dw = chr(tel[2]), chr(tel[3]), tel[4], tel[5]
        n = struct.unpack(">H", tel[6:8])[0]
        if typ != "D" or db not in self.dbs:
            return b"\x00\x00\x00\x0A"
        mem = self.dbs[db]
        if cmd == "E":
            return b"\x00\x00\x00\x00" + bytes(mem[2 * dw : 2 * dw + 2 * n])
        if cmd == "A":
            mem[2 * dw : 2 * dw + 2 * n] = tel[10 : 10 + 2 * n]
            return b"\x00\x00\x00\x00"
        return None


def test_3964r_framing():
    body = siemens3964r.telegram_body(b"\x01\x10\x02")
    assert body == bytes([0x01, 0x10, 0x10, 0x02, 0x10, 0x03, 0x10])  # BCC happens to be 0x10 and is not doubled
    assert siemens3964r.unstuff_telegram(body) == b"\x01\x10\x02"
    with pytest.raises(siemens3964r.S3964RError, match="BCC"):
        siemens3964r.unstuff_telegram(body[:-1] + b"\x11")
    h = siemens3964r.rk512_header("E", "DB", 10, 4, 8)
    assert h == bytes([0, 0, 0x45, 0x44, 10, 4, 0, 8, 0xFF, 0xFF])


def test_3964r_send_and_conflict(mgr):
    tb, attach = mgr
    fake = Fake3964R(conflict_first=True)
    c = attach(fake)
    r = tb["s3964r_send"](c, "00 00 41 44 0a 00 00 01 ff ff 10 10")
    assert r["conflicts"] == 1
    assert r["received_during_conflict"] == [fake.conflict_telegram.hex(" ")]
    assert fake.telegrams[-1] == bytes.fromhex("0000 4144 0a00 0001 ffff 1010")


def test_rk512_fetch_send(mgr):
    tb, attach = mgr
    fake = Fake3964R()
    c = attach(fake)
    r = tb["s3964r_rk512_fetch"](c, "DB", 10, 2, 3)
    assert r["words"] == [0x0405, 0x0607, 0x0809]
    big = tb["s3964r_rk512_fetch"](c, "DB", 10, 0, 100)  # 2 FETCH commands (64 + 36 words)
    assert len(big["words"]) == 100 and big["words"][99] == (198 << 8 | 199)
    tb["s3964r_rk512_send"](c, "DB", 10, 1, [0x1010, 0xABCD])
    assert bytes(fake.dbs[10][2:6]) == b"\x10\x10\xab\xcd"
    with pytest.raises(ToolFailure, match="0x0A"):
        tb["s3964r_rk512_fetch"](c, "DB", 99, 0, 1)


# ----------------------------------------------------------------------------- Siemens PPI


class FakeS7200(FakeSlave):
    def __init__(self, addr=2, not_ready_polls=1):
        super().__init__("8E1")
        self.addr = addr
        self.v = bytearray(range(256)) * 4
        self.pending: bytes | None = None
        self.not_ready = not_ready_polls
        self.polls: list[int] = []

    def handle(self):
        out = b""
        while self._in:
            f = ppi.parse_frame(bytes(self._in))
            if f is None:
                return out
            del self._in[: f["len"]]
            if f["da"] != self.addr:
                continue
            if f["type"] == "SD2" and f["fc"] == ppi.FC_SRD:
                self.pending = self.s7(f["data"])
                self._left = self.not_ready
                out += bytes([ppi.SC])
            elif f["type"] == "SD1" and f["fc"] in ppi.FC_POLL:
                self.polls.append(f["fc"])
                if self._left > 0:
                    self._left -= 1
                    out += bytes([ppi.SC])
                else:
                    out += ppi.sd2(f["sa"], self.addr, 0x08, self.pending)
            elif f["type"] == "SD1" and f["fc"] == ppi.FC_FDL_STATUS:
                out += ppi.sd1(f["sa"], self.addr, 0x00)
        return out

    def s7(self, pdu: bytes) -> bytes:
        ref = pdu[4:6]
        item = pdu[10 + 2 :]
        n, db, area = struct.unpack(">HHB", item[4:9])
        off = int.from_bytes(item[9:12], "big") // 8
        if area == 0x84 and db == 1:
            data = bytes([0xFF, 0x04]) + struct.pack(">H", n * 8) + bytes(self.v[off : off + n])
        else:
            data = bytes([0x0A, 0x00, 0x00, 0x00])
        params = b"\x04\x01"
        return b"\x32\x03\x00\x00" + ref + struct.pack(">HH", len(params), len(data)) + b"\x00\x00" + params + data


def test_ppi_known_frames():
    # libnodave / common S7-200 captures
    req = ppi.sd2(2, 0, ppi.FC_SRD, ppi.s7_read_pdu("V", 0, 1))
    assert req[:7].hex(" ") == "68 1b 1b 68 02 00 6c"
    assert req[7:31].hex(" ") == "32 01 00 00 00 00 00 0e 00 00 04 01 12 0a 10 02 00 01 00 01 84 00 00 00"
    assert req[-1] == 0x16 and req[-2] == sum(req[4:-2]) & 0xFF
    assert ppi.sd1(2, 0, 0x5C).hex(" ") == "10 02 00 5c 5e 16"


def test_ppi_read_and_scan(mgr):
    tb, attach = mgr
    fake = FakeS7200()
    c = attach(fake)
    r = tb["ppi_read"](c, "V", 100, 4)
    assert r["bytes"] == [100, 101, 102, 103] and r["words_be"] == [0x6465, 0x6667]
    assert fake.polls == [0x5C, 0x7C]  # E5 once, then the alternate FCB poll
    with pytest.raises(ToolFailure, match="object does not exist"):
        tb["ppi_read"](c, "M", 0, 1)
    found = tb["ppi_scan"](c, 0, 4, timeout=0.05)["found"]
    assert [f["address"] for f in found] == [2] and found[0]["station_type"] == "slave"


# ----------------------------------------------------------------------------- Danfoss FC


class FakeDanfoss(FakeSlave):
    def __init__(self, address=1):
        super().__init__("8E1")
        self.address = address
        self.params = {341: 1000, 414: 500, 1613: 5000, 1690: 0x00012345}
        self.ctw = 0
        self.ref = 0

    def handle(self):
        raw = bytes(self._in)
        n = danfoss_fc.expected_length(raw)
        if n is None or len(raw) < n:
            return b""
        del self._in[:n]
        f = raw[:n]
        assert xor8(f[:-1]) == f[-1]
        adr = f[2] & 0x7F if f[2] & 0x80 else f[2] & 0x1F
        if adr != self.address:
            return b""
        data = f[3:-1]
        pkw = None
        if len(data) == 12:
            pke, ind, pwe = struct.unpack(">HHI", data[:8])
            ak, pnu = pke >> 12, pke & 0xFFF
            if pnu not in self.params:
                pkw = ((7 << 12) | pnu, ind, 0)
            elif ak == 1:
                v = self.params[pnu]
                pkw = (((2 if v > 0xFFFF else 1) << 12) | pnu, ind, v)
            elif ak in (2, 3, 13, 14):
                self.params[pnu] = pwe
                pkw = (((2 if ak in (3, 13) else 1) << 12) | pnu, ind, pwe)
            data = data[8:]
        ctw, ref = struct.unpack(">HH", data[:4])
        if ctw & 0x0400:  # data valid
            self.ctw, self.ref = ctw, ref
        running = self.ctw & 0x0040 and self.ctw & 0x0400
        stw = 0x0207 | (0x0900 if running else 0)
        return danfoss_fc.build(self.address, (stw, self.ref if running else 0), pkw)


def test_danfoss_known_pke():
    f = danfoss_fc.build(1, (0, 0), (danfoss_fc.pke(danfoss_fc.AK_REQUEST["write_eeprom_word"], danfoss_fc.pnu_from_text("4-14")), 0, 1000))
    assert f[:3] == b"\x02\x0e\x01" and f[3:5] == b"\xe1\x9e" and f[7:11] == b"\x00\x00\x03\xe8"
    assert danfoss_fc.pke(1, danfoss_fc.pnu_from_text("3-41")) == 0x1155
    assert danfoss_fc.adr_byte(1) == 0x01 and danfoss_fc.adr_byte(100) == 0xE4


def test_danfoss_tools(mgr):
    tb, attach = mgr
    fake = FakeDanfoss()
    c = attach(fake)
    r = tb["danfoss_read_parameter"](c, "3-41", conversion_index=-2)
    assert r["value"] == 1000 and r["scaled"] == pytest.approx(10.0)
    assert tb["danfoss_read_parameter"](c, "16-90")["value"] == 0x12345
    w = tb["danfoss_write_parameter"](c, "4-14", 1000, eeprom=True)
    assert w["readback"] == 1000 and fake.params[414] == 1000
    with pytest.raises(ToolFailure, match="illegal parameter number"):
        tb["danfoss_read_parameter"](c, "20-99")
    st = tb["danfoss_control"](c)
    assert "running" not in st["status"] and "bus control (0 = local operation)" in st["status"]
    with pytest.raises(ToolFailure, match="confirm"):
        tb["danfoss_control"](c, "start", reference_percent=50)
    st = tb["danfoss_control"](c, "start", reference_percent=50, confirm=True)
    assert "running" in st["status"] and st["main_actual_percent"] == 50.0
    assert fake.ctw == 0x047C and fake.ref == 0x2000


# ----------------------------------------------------------------------------- J1708 / J1587


def _msg(mid, data):
    return j1708.build(mid, bytes(data))


def test_j1708_decode():
    m1 = _msg(128, [84, 0x64, 190, 0x40, 0x1F, 110, 0xC8])  # 50 mph, 2000 rpm, 200 degF
    m2 = _msg(128, [194, 2, 110, 0x03, 168, 0x18, 0x01])  # fault PID 110 FMI 3; 14.0 V
    assert sum(m1) & 0xFF == 0
    out = j1708.decode_stream(b"\x55" + m1 + m2)
    assert out["skipped_bytes"] == 1 and len(out["messages"]) == 2
    p = {x["pid"]: x for x in out["messages"][0]["params"]}
    assert p[84]["value"] == 50.0 and p[190]["value"] == 2000.0 and p[110]["value"] == 200
    p2 = {x["pid"]: x for x in out["messages"][1]["params"]}
    assert p2[194]["faults"] == [{"fmi": 3, "type": "PID", "id": 110, "active": True}]
    assert p2[168]["value"] == pytest.approx(14.0)
    assert out["messages"][0]["source"] == "engine #1"


class FakeTruck(FakeSlave):
    """Broadcasts J1708 messages continuously; answers PID requests from MID 172."""

    def __init__(self):
        super().__init__("8N1")
        self.msgs = [_msg(128, [190, 0x40, 0x1F]), _msg(130, [84, 0x50])]
        self._i = 0

    def read(self, timeout):
        frames = super().read(timeout)
        self.emit(self.msgs[self._i % 2])
        self._i += 1
        return frames

    def handle(self):
        raw = bytes(self._in)
        self._in.clear()
        if raw[:2] == bytes([172, 0]) and j1708.checksum_ok(raw):
            if raw[2] == 247:
                return _msg(128, [247, 4, 0x10, 0x27, 0, 0])  # 10000 x 0.05 h
        return b""


def test_j1708_tools(mgr):
    tb, attach = mgr
    c = attach(FakeTruck())
    out = tb["j1708_listen"](c, 0.3)
    assert out["messages"] and out["skipped_bytes"] == 0
    assert {m["mid"] for m in out["messages"]} == {128, 130}
    r = tb["j1708_request"](c, 247, listen_s=0.3)
    assert r["sent"] == _msg(172, [0, 247]).hex(" ")
    hours = [p for m in r["answers"] for p in m["params"] if p["pid"] == 247]
    assert hours[0]["value"] == pytest.approx(10000 * 0.05)
    assert tb["j1708_decode"](_msg(128, [84, 10]).hex())["messages"][0]["params"][0]["value"] == 5.0


def test_hostlink_test_without_echo(mgr):
    tb, attach = mgr
    c = attach(FakeOmron())
    assert tb["hostlink_test"](c, "PING", timeout=0.3)["ok"]  # reply identical to the request on a non-echo line


# ----------------------------------------------------------------------------- library


def test_serial_plc_library_entries():
    from wirepilot.library import Library

    lib = Library.load()
    protos = ["omron-hostlink", "mitsubishi-fx-port", "mitsubishi-computer-link", "siemens-3964r", "siemens-ppi", "siemens-mpi", "danfoss-fc", "j1708", "modbus-plus", "mitsubishi-inverter"]
    devices = ["omron-cp1e", "omron-cp1h", "omron-cj1m", "mitsubishi-fx3u", "mitsubishi-fx2n", "siemens-s7-200", "danfoss-fc-302", "abb-acs580", "yaskawa-ga500", "yaskawa-v1000", "schneider-altivar-320", "lenze-i500", "weg-cfw500", "mitsubishi-fr-e800"]
    adapters = ["mitsubishi-usb-sc09-fx", "omron-cs1w-cif31", "siemens-usb-ppi-cable"]
    mine = protos + devices + adapters
    assert not [e for e in lib.errors if any(f"{m}.yaml" in e for m in mine)]  # other groups' files are not checked here
    tb = build_toolbox(ConnectionManager())
    for p in protos:
        e = lib.protocols[p]
        for k in ("name", "summary", "physical", "defaults", "status", "tools"):
            assert k in e, (p, k)
        for t in e["tools"]:
            assert t in tb, (p, t)
    for d in devices:
        assert lib.devices[d]["verified"] is False
        assert lib.hookup(d)["plans"], d
    for a in adapters:
        assert lib.adapters[a]["verified"] is False
    assert "mitsubishi-fx3u" in [r["id"] for r in lib.search("fx3u")]
    assert any(a["id"] == "mitsubishi-usb-sc09-fx" for p in lib.hookup("mitsubishi-fx2n")["plans"] for a in p.get("suggested_adapters", []))
