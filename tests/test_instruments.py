"""Instruments group: HART, GPIB (Prologix), XMODEM/YMODEM, DMX512, SDI-12, LIN, IEC 62056-21,
M-Bus, Telnet and the recogniser. No hardware: every device is a fake Transport."""

from __future__ import annotations

import threading
import time
from collections import deque
from functools import reduce

import pytest

from wirepilot.connection import Connection, ConnectionManager
from wirepilot.protocols import dmx512, gpib_prologix, hart, iec62056, lin, mbus, sdi12, telnet, xmodem
from wirepilot.protocols.recognize_instruments import recognize
from wirepilot.tools import ToolFailure, build_toolbox
from wirepilot.transports.base import Frame, Transport


# ----------------------------------------------------------------------------- fakes


class FakeDevice(Transport):
    """Byte-stream device. Subclasses implement handle(data) and call reply(bytes)."""

    kind = "serial"

    def __init__(self, baudrate: int = 9600, framing: str = "8N1"):
        self.settings = {"baudrate": baudrate, "framing": framing}
        self._rx: deque[bytes] = deque()
        self._lock = threading.Lock()
        self._open = False
        self.breaks: list[float] = []
        self.writes: list[bytes] = []
        self.configs: list[dict] = []

    def open(self):
        self._open = True

    def close(self):
        self._open = False

    @property
    def is_open(self):
        return self._open

    def write(self, data, **meta):
        self.writes.append(bytes(data))
        self.handle(bytes(data))

    def handle(self, data: bytes) -> None:
        pass

    def on_break(self) -> None:
        pass

    def reply(self, data: bytes) -> None:
        with self._lock:
            self._rx.append(bytes(data))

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
            time.sleep(0.002)

    def describe(self):
        return {"kind": self.kind, "port": f"fake-{id(self)}", **self.settings}

    def configure(self, **s):
        s = {k: v for k, v in s.items() if v is not None}
        if "framing" in s:
            s["framing"] = str(s["framing"]).upper()
        self.settings.update({k: v for k, v in s.items() if k in ("baudrate", "framing")})
        self.configs.append(dict(s))
        return self.describe()

    def control(self, rts=None, dtr=None, send_break=None):
        if send_break:
            self.breaks.append(send_break)
            self.on_break()
        return {"rts": rts, "dtr": dtr}


def attach(manager: ConnectionManager, transport: Transport, cid: str) -> Connection:
    c = Connection(cid, transport)
    c.start()
    manager._conns[cid] = c
    return c


@pytest.fixture
def mt():
    m = ConnectionManager()
    yield m, build_toolbox(m)
    m.close_all()


def xor(b: bytes) -> int:
    return reduce(lambda a, x: a ^ x, b, 0)


# ============================================================================= HART


def test_hart_known_frames_and_packed_ascii():
    # Command 0 to polling address 0, primary master, 5 preambles: the frame quoted in HART
    # modem manuals and open-source stacks: FF FF FF FF FF 02 80 00 00 82.
    assert hart.build_frame(0, b"", 0).hex(" ") == "ff ff ff ff ff 02 80 00 00 82"
    # Hand-built HART 5 command 0 reply (Rosemount id 0x26), checksum 0x28 computed by XOR.
    rsp = bytes.fromhex("ff ff ff ff ff 06 80 00 0e 00 00 fe 26 06 05 05 01 07 08 00 12 34 56 28")
    f = hart.find_frames(rsp)[0]
    assert f["checksum_ok"] and f["frame_type"].startswith("ACK") and f["command"] == 0
    d = hart.decode_cmd0(f["data"])
    assert d["manufacturer"] == "Rosemount" and d["device_type"] == 6 and d["long_address"] == "2606123456"
    assert d["universal_revision"] == 5 and d["device_id"] == "123456"
    # Packed ASCII: 'A' packs to 0x01, ' ' to 0x20; 8 characters in 6 bytes.
    assert hart.pack_ascii("A", 3) == bytes([0x06, 0x08, 0x20])  # "A   " -> 000001 100000 100000 100000
    assert hart.unpack_ascii(hart.pack_ascii("PT-101", 6)) == "PT-101  "
    assert hart.decode_response_code(0x88)["communication_error"]
    assert hart.decode_response_code(64)["text"] == "command not implemented"
    assert hart.decode_device_status(0x11) == ["more status available (read command 48)", "primary variable out of limits"]


class FakeHart(FakeDevice):
    """HART 5 transmitter at polling address 0 (or `poll`), long address 26 06 12 34 56."""

    LONG = "2606123456"

    def __init__(self, poll: int = 0):
        super().__init__(9600, "8N1")
        self.poll = poll
        self.buf = bytearray()

    def _ack(self, req: dict, data: bytes, rc: int = 0, status: int = 0x00) -> None:
        addr = req["address"] if isinstance(req["address"], int) else bytes.fromhex(req["address"])
        self.reply(hart.build_frame(req["command"], bytes([rc, status]) + data, addr, 5, req["primary_master"], frame_type=hart.ACK))

    def handle(self, data):
        self.buf.extend(data)
        frames = hart.find_frames(bytes(self.buf))
        if not frames:
            return
        self.buf.clear()
        if self.settings["baudrate"] != 1200 or self.settings["framing"] != "8O1":
            return  # wrong line settings: the modem sees garbage
        for f in frames:
            if f["type"] != hart.STX or not f["checksum_ok"]:
                continue
            cmd = f["command"]
            if f["long_address"]:
                if f["address"] != self.LONG:
                    continue
            elif f["address"] != self.poll or cmd != 0:
                continue
            if cmd == 0:
                self._ack(f, bytes.fromhex("fe 26 06 05 05 01 07 08 00 12 34 56"))
            elif cmd == 1:
                self._ack(f, bytes([12]) + bytes.fromhex("41466666"))  # 12.4 kPa
            elif cmd == 2:
                self._ack(f, bytes.fromhex("41500000") + bytes.fromhex("42480000"))  # 13.0 mA, 50 %
            elif cmd == 3:
                self._ack(f, bytes.fromhex("41500000") + bytes([12]) + bytes.fromhex("41466666") + bytes([32]) + bytes.fromhex("41bc0000"), status=0x10)
            elif cmd == 12:
                self._ack(f, hart.pack_ascii("CALIBRATED 2026", 24))
            elif cmd == 13:
                self._ack(f, hart.pack_ascii("PT-101", 6) + hart.pack_ascii("TANK 3 LEVEL", 12) + bytes([15, 6, 126]))
            elif cmd == 48:
                self._ack(f, bytes(6) + bytes([0x01, 0x00, 0x00]))
            else:
                self._ack(f, b"", rc=64)


def test_hart_tools_against_fake_transmitter(mt):
    m, tb = mt
    dev = FakeHart()
    attach(m, dev, "h1")
    scan = tb["hart_scan"]("h1", first=0, last=2, timeout=0.3)
    assert [d["polling_address"] for d in scan["devices"]] == [0]
    assert dev.settings == {"baudrate": 1200, "framing": "8O1"}  # set by the tool
    assert scan["devices"][0]["long_address"] == FakeHart.LONG
    pv = tb["hart_read_pv"]("h1")
    assert pv["decoded"]["units"] == "kPa" and pv["decoded"]["pv"] == pytest.approx(12.4, abs=1e-4)
    assert pv["request_hex"].startswith("ff ff ff ff ff 82 a6 06 12 34 56 01 00")  # long frame, master bit set
    v = tb["hart_read_variables"]("h1")
    assert v["decoded"]["loop_current_ma"] == 13.0 and v["decoded"]["sv"]["units"] == "degC"
    assert v["decoded"]["sv"]["value"] == 23.5
    assert v["command_2"]["percent_of_range"] == 50.0
    assert "more status available (read command 48)" in v["device_status"]
    t = tb["hart_read_tag"]("h1")
    assert t["tag_descriptor_date"] == {"tag": "PT-101", "descriptor": "TANK 3 LEVEL", "date": "2026-06-15"}
    assert t["message"] == "CALIBRATED 2026"
    st = tb["hart_read_status"]("h1")
    assert st["decoded"]["extended_device_status"] == ["maintenance required"]
    raw = tb["hart_command"]("h1", 200)
    assert raw["response_code"]["code"] == 64 and raw["response_code"]["class"] == "error"
    dec = tb["hart_decode"](pv["reply_hex"])
    assert dec["frames"][0]["decoded"]["units"] == "kPa"


def test_hart_no_reply_hint(mt):
    m, tb = mt
    attach(m, FakeHart(poll=3), "h2")
    with pytest.raises(ToolFailure, match="loop resistance"):
        tb["hart_identify"]("h2", address=0, timeout=0.2)
    assert tb["hart_identify"]("h2", address=3, timeout=0.5)["decoded"]["device_id"] == "123456"


# ============================================================================= GPIB (Prologix)


class FakePrologix(FakeDevice):
    def __init__(self):
        super().__init__(115200, "8N1")
        self.addr = 0
        self.buf = b""
        self.pending = ""
        self.instruments = {5: "HEWLETT-PACKARD,34401A,0,11-5-2", 22: "KEITHLEY INSTRUMENTS INC.,MODEL 2000,1234,A20"}
        self.log: list[str] = []

    def handle(self, data):
        self.buf += data
        while b"\n" in self.buf:
            line, self.buf = self.buf.split(b"\n", 1)
            s = line.decode().strip()
            self.log.append(s)
            if s == "++ver":
                self.reply(b"Prologix GPIB-USB Controller version 6.107\r\n")
            elif s.startswith("++addr "):
                self.addr = int(s.split()[1])
            elif s == "++read eoi":
                if self.pending:
                    self.reply(self.pending.encode() + b"\n")
                self.pending = ""
            elif s.startswith("++spoll"):
                self.reply(b"16\r\n")
            elif s.startswith("++"):
                pass
            elif self.addr in self.instruments:
                if s == "*IDN?":
                    self.pending = self.instruments[self.addr]
                elif s.endswith("?"):
                    self.pending = "+1.23456789E+00"


def test_gpib_prologix(mt):
    m, tb = mt
    dev = FakePrologix()
    attach(m, dev, "g1")
    s = tb["gpib_setup"]("g1")
    assert s["controller"] == "Prologix" and "++mode 1" in dev.log and "++auto 0" in dev.log and "++eos 2" in dev.log
    scan = tb["gpib_scan"]("g1", first=1, last=25, timeout=0.15)
    assert [i["address"] for i in scan["instruments"]] == [5, 22]
    q = tb["gpib_query"]("g1", 5, "MEAS:VOLT:DC?")
    assert q["reply"] == "+1.23456789E+00" and dev.addr == 5
    w = tb["gpib_query"]("g1", 22, "*RST")
    assert "reply" not in w and dev.log[-1] == "*RST"
    sp = tb["gpib_control"]("g1", "spoll", 22)
    assert sp["status_byte"] == 16 and sp["bits"]["MAV message available (bit 4)"]
    assert gpib_prologix.escape_binary(b"a+\n") == b"a\x1b+\x1b\n"
    with pytest.raises(ToolFailure):
        tb["gpib_query"]("g1", 31, "*IDN?")


# ============================================================================= XMODEM / YMODEM


class Pipe(FakeDevice):
    """One end of a null-modem cable. corrupt: block numbers whose first transmission is damaged."""

    def __init__(self):
        super().__init__(115200, "8N1")
        self.peer: Pipe | None = None
        self.corrupt: set[int] = set()

    def write(self, data, **meta):
        data = bytes(data)
        if data[:1] in (b"\x01", b"\x02") and len(data) > 3 and data[1] in self.corrupt:
            self.corrupt.discard(data[1])
            data = data[:10] + bytes([data[10] ^ 0xFF]) + data[11:]
        self.writes.append(data)
        self.peer.reply(data)


def pipe_pair(m: ConnectionManager | None = None):
    a, b = Pipe(), Pipe()
    a.peer, b.peer = b, a
    if m is not None:
        return attach(m, a, "xa"), attach(m, b, "xb"), a
    ca, cb = Connection("pa", a), Connection("pb", b)
    ca.start()
    cb.start()
    return ca, cb, a


def run_bg(fn, *args, **kw):
    box: dict = {}

    def go():
        try:
            box["result"] = fn(*args, **kw)
        except Exception as e:  # surfaced by the test
            box["error"] = e

    t = threading.Thread(target=go, daemon=True)
    t.start()
    return t, box


def test_xmodem_block_format_and_crc():
    assert xmodem.crc16_xmodem(b"123456789") == 0x31C3  # CRC catalogue check value for CRC-16/XMODEM
    blk = xmodem.make_block(1, b"AB", crc=True)
    assert blk[:3] == b"\x01\x01\xfe" and len(blk) == 3 + 128 + 2 and blk[5] == 0x1A
    assert blk[-2:] == xmodem.crc16_xmodem(blk[3:131]).to_bytes(2, "big")
    blk = xmodem.make_block(2, b"AB", crc=False)
    assert len(blk) == 132 and blk[-1] == (0x41 + 0x42 + 0x1A * 126) & 0xFF
    assert xmodem.make_block(3, bytes(300))[0] == 0x02  # 1K block
    assert xmodem.parse_ymodem_header(xmodem.ymodem_header("fw.bin", 1234, 0o14567)) == {"name": "fw.bin", "size": 1234, "mtime": 0o14567}


@pytest.mark.parametrize("rx_mode,block,corrupt", [("crc", 128, set()), ("checksum", 128, {2}), ("crc", 1024, {1})])
def test_xmodem_roundtrip(rx_mode, block, corrupt):
    a, b, pa = pipe_pair()
    pa.corrupt = set(corrupt)
    payload = bytes(range(256)) * 9 + b"tail"
    try:
        t, box = run_bg(xmodem.send, a, payload, block_size=block, start_timeout=5)
        data, stats = xmodem.receive(b, mode=rx_mode, start_timeout=5, strip_padding=True)
        t.join(5)
        assert "error" not in box, box.get("error")
        assert data == payload
        assert box["result"]["crc"] == (rx_mode == "crc")
        assert box["result"]["retries"] == len(corrupt)
        assert stats["naks"] == len(corrupt)
    finally:
        a.stop()
        b.stop()


def test_ymodem_batch_roundtrip():
    a, b, _ = pipe_pair()
    files = [("one.cfg", b"line1\r\nline2\r\n" * 20), ("empty.bin", b""), ("fw.bin", bytes(range(256)) * 5 + b"\x1a\x1a")]
    try:
        t, box = run_bg(xmodem.ymodem_send, a, files, start_timeout=5)
        got, stats = xmodem.ymodem_receive(b, start_timeout=5)
        t.join(5)
        assert "error" not in box, box.get("error")
        assert [(f["name"], f["data"]) for f in got] == files  # exact sizes, trailing 0x1A kept
        assert stats["files"][2]["bytes"] == 1282
    finally:
        a.stop()
        b.stop()


def test_xmodem_tools_use_transfer_folder(mt, tmp_path, monkeypatch):
    from wirepilot.toolsets import instruments

    m, tb = mt
    monkeypatch.setattr(instruments, "TRANSFER_DIR", tmp_path)
    (tmp_path / "cfg.txt").write_bytes(b"hello device\n" * 30)
    a, b, _ = pipe_pair(m)
    t, box = run_bg(xmodem.receive, b, start_timeout=5)
    r = tb["xmodem_send"]("xa", "cfg.txt")
    t.join(5)
    assert box["result"][0].rstrip(b"\x1a") == b"hello device\n" * 30
    assert r["blocks"] == 4 and r["file"] == "cfg.txt"
    for bad in ("../secret", "a/b.txt", "C:\\x.bin", "..", ".hidden", ""):
        with pytest.raises(ToolFailure):
            tb["xmodem_send"]("xa", bad)
    # receive through the tool, YMODEM, with a hostile file name from the sender
    t, box = run_bg(xmodem.ymodem_send, a, [("../../etc/passwd", b"x" * 10)], start_timeout=5)
    r = tb["ymodem_receive"]("xb", start_timeout=5)
    t.join(5)
    assert r["saved"][0]["saved"] == str(tmp_path / "passwd") and (tmp_path / "passwd").read_bytes() == b"x" * 10
    assert {f["name"] for f in tb["xmodem_list_files"]()["files"]} == {"cfg.txt", "passwd"}


# ============================================================================= DMX512


def test_dmx_open_and_pro(mt):
    m, tb = mt
    dev = FakeDevice()
    attach(m, dev, "d1")
    r = tb["dmx_send"]("d1", channels={"1": 255, "3": 10}, frames=3, refresh_hz=44)
    assert dev.settings == {"baudrate": 250000, "framing": "8N2"}
    pkts = [w for w in dev.writes if len(w) == 513]
    assert len(pkts) == 3 and pkts[0][:4] == bytes([0, 255, 0, 10])
    assert len(dev.breaks) == 3 and dev.breaks[0] == pytest.approx(120e-6)
    assert r["frames_sent"] == 3 and r["nonzero_channels"] == {"1": 255, "3": 10}
    tb["dmx_send"]("d1", values=[1, 2], start_channel=511)  # universe is remembered
    assert dev.writes[-1][1] == 255 and dev.writes[-1][-2:] == bytes([1, 2])
    assert tb["dmx_get"]("d1")["nonzero_channels"]["512"] == 2
    dev.writes.clear()
    tb["dmx_send"]("d1", channels={"2": 7}, adapter="pro")
    msg = dev.writes[-1]
    # Enttec DMX USB Pro API: 0x7E, label 6, length LSB/MSB (513 = 0x0201), start code, slots, 0xE7
    assert msg[:5] == bytes([0x7E, 6, 0x01, 0x02, 0x00]) and msg[-1] == 0xE7 and len(msg) == 518
    dev.writes.clear()
    dev.configs.clear()
    tb["dmx_send"]("d1", frames=1, break_method="baud", universe_size=24)
    assert {"baudrate": 90000, "framing": "8N2"} in dev.configs and dev.writes[0] == b"\x00" and len(dev.writes[1]) == 25
    tb["dmx_blackout"]("d1", frames=1)
    assert tb["dmx_get"]("d1")["nonzero_channels"] == {}
    with pytest.raises(ToolFailure):
        tb["dmx_send"]("d1", channels={"513": 1})


# ============================================================================= SDI-12


def test_sdi12_crc_spec_example():
    # SDI-12 Specification v1.4, 4.4.12: "0D0!" -> "0+3.14OqZ<CR><LF>"
    assert sdi12.crc_chars(b"0+3.14") == "OqZ"
    assert sdi12.check_crc("0+3.14OqZ") == (True, "0+3.14")
    assert sdi12.parse_values("+1.23-4.5+7") == [1.23, -4.5, 7.0]
    ident = sdi12.parse_identification("013ACMECORPSENS01100SN123")
    assert ident == {"address": "0", "sdi12_version": "1.3", "vendor": "ACMECORP", "model": "SENS01", "model_version": "100", "optional": "SN123"}


class FakeSdi12(FakeDevice):
    """One SDI-12 sensor behind a level circuit that echoes the command. Answers only at
    1200 7E1 and only after a break."""

    def __init__(self):
        super().__init__(9600, "8N1")
        self.address = "0"
        self.awake = False
        self.buf = b""
        self.crc_next = False

    def on_break(self):
        self.awake = True
        self.buf = b""

    def handle(self, data):
        self.reply(data)  # echo
        if not self.awake or self.settings != {"baudrate": 1200, "framing": "7E1"}:
            return
        self.buf += data
        if not self.buf.endswith(b"!"):
            return
        cmd = self.buf.decode()
        self.buf = b""
        self.awake = False
        a = self.address
        if cmd == "?!":
            return self.reply(f"{a}\r\n".encode())
        if cmd[0] != a:
            return
        body = cmd[1:-1]
        r = None
        if body == "":
            r = a
        elif body == "I":
            r = f"{a}13ACMECORPSENS01100SN123"
        elif body == "M":
            self.crc_next = False
            r = f"{a}0012"
            threading.Timer(0.2, lambda: self.reply(f"{a}\r\n".encode())).start()  # service request
        elif body == "MC":
            self.crc_next = True
            r = f"{a}0002"
        elif body == "C":
            self.crc_next = False
            r = f"{a}00002"
        elif body == "D0":
            v = f"{a}+3.14-2.5"
            r = v + sdi12.crc_chars(v.encode()) if self.crc_next else v
        elif body == "R0":
            r = f"{a}+21.5"
        elif body.startswith("A") and len(body) == 2:
            self.address = body[1]
            r = self.address
        if r is not None:
            self.reply(r.encode() + b"\r\n")


def test_sdi12_tools(mt):
    m, tb = mt
    dev = FakeSdi12()
    attach(m, dev, "s1")
    ident = tb["sdi12_identify"]("s1", "0")
    assert dev.settings == {"baudrate": 1200, "framing": "7E1"} and ident["vendor"] == "ACMECORP"
    assert all(b >= 0.012 for b in dev.breaks)
    meas = tb["sdi12_measure"]("s1", "0")
    assert meas["values"] == [3.14, -2.5] and meas["wait_s"] == 1 and meas["service_request"] is True
    crc = tb["sdi12_measure"]("s1", "0", crc=True)
    assert crc["command"] == "0MC!" and crc["values"] == [3.14, -2.5] and crc["crc_ok"] is True
    conc = tb["sdi12_measure"]("s1", "0", kind="C")
    assert conc["expected_values"] == 2 and conc["values"] == [3.14, -2.5]
    assert tb["sdi12_measure"]("s1", "0", kind="R")["values"] == [21.5]
    assert [s["address"] for s in tb["sdi12_scan"]("s1", "0123")["sensors"]] == ["0"]
    assert tb["sdi12_change_address"]("s1", "0", "5")["new"] == "5"
    assert tb["sdi12_query_address"]("s1")["address"] == "5"
    assert tb["sdi12_command"]("s1", "5!")["reply"] == "5"
    with pytest.raises(ToolFailure, match="no reply"):
        tb["sdi12_identify"]("s1", "0")


# ============================================================================= LIN


def test_lin_pid_and_checksum():
    assert lin.protected_id(0x3C) == 0x3C and lin.protected_id(0x3D) == 0x7D  # diagnostic frames
    assert lin.protected_id(0x00) == 0x80 and lin.protected_id(0x3F) == 0xBF
    assert lin.id_from_pid(0x7D) == 0x3D and lin.id_from_pid(0x3D) is None
    # LIN 2.x specification checksum example: PID 0x4A, data 55 93 E5 -> enhanced checksum 0xE6
    assert lin.checksum(bytes([0x55, 0x93, 0xE5]), 0x4A, enhanced=True) == 0xE6
    assert lin.checksum(b"\x01\x02", None, enhanced=False) == 0xFC
    assert lin.checksum(bytes([1] * 8), 0x3C, enhanced=True) == lin.checksum(bytes([1] * 8), None, enhanced=False)


class FakeLinSlave(FakeDevice):
    """UART + transceiver: every byte on the bus is read back. Slave publishes id 0x10
    (2 bytes, enhanced checksum) and answers ReadByIdentifier on 0x3C/0x3D."""

    def __init__(self):
        super().__init__(19200, "8N1")
        self.after_break = False
        self.buf = b""
        self.diag_pending: bytes | None = None
        self.published: dict[int, bytes] = {}

    def on_break(self):
        self.reply(b"\x00")  # a break is read as 0x00 with a framing error
        self.after_break = True
        self.buf = b""

    def handle(self, data):
        self.reply(data)  # single-wire bus: our own bytes come back
        if not self.after_break:
            return
        self.buf += data
        if len(self.buf) < 2 or self.buf[0] != 0x55:
            return
        pid = self.buf[1]
        fid = lin.id_from_pid(pid)
        if fid == 0x10 and len(self.buf) == 2:
            d = b"\x12\x34"
            self.reply(d + bytes([lin.checksum(d, pid, True)]))
            self.after_break = False
        elif fid == 0x3D and len(self.buf) == 2 and self.diag_pending:
            req = self.diag_pending
            self.diag_pending = None
            if req[2] == 0xB2 and req[3] == 0:
                d = bytes([0x0A, 0x06, 0xF2, 0x34, 0x12, 0x78, 0x56, 0x01])
                self.reply(d + bytes([lin.checksum(d, None, False)]))
            self.after_break = False
        elif fid == 0x3C and len(self.buf) == 11:
            if self.buf[-1] == lin.checksum(self.buf[2:10], None, False):
                self.diag_pending = self.buf[2:10]
            self.after_break = False
        elif fid == 0x20 and len(self.buf) == 7:
            self.published[0x20] = self.buf[2:6]
            self.after_break = False


def test_lin_master_and_sniffer(mt):
    m, tb = mt
    dev = FakeLinSlave()
    attach(m, dev, "l1")
    r = tb["lin_frame"]("l1", 0x10)
    assert r["data"] == "12 34" and r["checksum_model"] == "enhanced (LIN 2.x)" and r["pid"] == "0x50"
    assert dev.breaks[0] == pytest.approx(13 / 19200)
    p = tb["lin_frame"]("l1", 0x20, data="01 02 03 04")
    assert dev.published[0x20] == b"\x01\x02\x03\x04" and "warning" not in p
    pid = tb["lin_read_product_id"]("l1", nad=0x0A)
    assert pid["product_id"] == {"supplier_id": "0x1234", "function_id": "0x5678", "variant": 1}
    assert pid["request"]["sent"].startswith("55 3c 0a 06 b2 00")
    with pytest.raises(ToolFailure, match="no slave response"):
        tb["lin_frame"]("l1", 0x11, timeout=0.05)
    # sniffing a capture: two frames back to back
    d1 = b"\x12\x34"
    cap = b"\x00\x55\x50" + d1 + bytes([lin.checksum(d1, 0x50)]) + b"\x00\x55" + bytes([lin.protected_id(0x01)]) + b"\xaa\x55" + bytes([lin.checksum(b"\xaa\x55", None, False)])
    frames = tb["lin_decode"](cap.hex())["frames"]
    assert [f["id"] for f in frames] == ["0x10", "0x01"]
    assert frames[1]["checksum_model"].startswith("classic")


# ============================================================================= IEC 62056-21

IEC_DATA = (
    "0.0.0(12345678)\r\nC.1.0(87654321)\r\n1.8.0(001234.567*kWh)\r\n1.8.1(000999.000*kWh)\r\n"
    "1-0:2.8.0*255(000012.000*kWh)\r\n32.7.0(230.1*V)\r\n0.9.1(123456)\r\nF.F(00000000)\r\n!\r\n"
)


class FakeMeter(FakeDevice):
    """Mode C meter: identification at 300 7E1 announcing 9600 ('5'), data after the ACK."""

    def __init__(self, ident: bytes = b"/ISk5MT174-0001\r\n"):
        super().__init__(9600, "8N1")
        self.ident = ident
        self.buf = b""
        self.data_baud: int | None = None

    def block(self) -> bytes:
        body = IEC_DATA.encode() + b"\x03"
        return b"\x02" + body + bytes([iec62056.bcc(body)])

    def handle(self, data):
        self.buf += data
        if not self.buf.endswith(b"\r\n"):
            return
        msg, self.buf = self.buf, b""
        if self.settings["framing"] != "7E1" or self.settings["baudrate"] != 300:
            return
        if msg == b"/?!\r\n":
            self.reply(self.ident)
        elif msg[:1] == b"\x06" and len(msg) == 6:
            baud = iec62056.BAUD_C[chr(msg[2])]
            self.data_baud = baud

            def send():
                if self.settings["baudrate"] == baud:
                    self.reply(self.block())
                else:
                    self.reply(b"\xf8\x00\x80")

            threading.Timer(0.35, send).start()


def test_iec62056_parsing():
    ident = iec62056.parse_identification(b"/ISk5MT174-0001\r\n")
    assert ident["manufacturer"] == "ISK" and ident["fast_reaction_20ms"] and ident["max_baud"] == 9600 and ident["ident"] == "MT174-0001"
    ext = iec62056.parse_identification(b"/LGZ4\\2ZMD3104107.B32\r\n")
    assert ext["enhanced_capability"] == "2" and ext["max_baud"] == 4800
    items = iec62056.parse_data_lines(IEC_DATA)
    e = {i["obis"]: i for i in items}
    assert e["1.8.0"]["values"][0] == {"raw": "001234.567*kWh", "unit": "kWh", "value": 1234.567}
    assert e["1.8.1"]["meaning"] == "active power import (+P), energy register (time integral 1), tariff 1"
    assert e["1-0:2.8.0*255"]["meaning"].startswith("active power export (-P), energy register")
    assert e["32.7.0"]["meaning"].startswith("L1 voltage, instantaneous")
    assert e["C.1.0"]["meaning"] == "meter serial number"


def test_iec62056_readout(mt):
    m, tb = mt
    dev = FakeMeter()
    attach(m, dev, "i1")
    r = tb["iec62056_readout"]("i1", timeout=5)
    assert r["identification"]["manufacturer"] == "ISK" and r["readout_baud"] == 9600 and dev.data_baud == 9600
    assert r["bcc_ok"] is True and r["complete"] is True
    vals = {i["obis"]: i["values"][0].get("value") for i in r["items"]}
    assert vals["1.8.0"] == 1234.567 and vals["32.7.0"] == 230.1
    assert r["ack_sent"] == "06 30 35 30 0d 0a"
    r2 = tb["iec62056_readout"]("i1", baud_switch=False, timeout=5)
    assert r2["readout_baud"] == 300 and r2["bcc_ok"]
    r3 = tb["iec62056_readout"]("i1", max_baud=2400, timeout=5)
    assert r3["readout_baud"] == 2400


def test_iec62056_silent_meter(mt):
    m, tb = mt
    attach(m, FakeDevice(), "i2")
    with pytest.raises(ToolFailure, match="no identification"):
        tb["iec62056_readout"]("i2", timeout=1)


# ============================================================================= M-Bus

# m-bus.com documentation, "Example for a RSP_UD with variable data structure answer (mode 1)"
MBUS_EXAMPLE = "68 1F 1F 68 08 02 72 78 56 34 12 24 40 01 07 55 00 00 00 03 13 15 31 00 DA 02 3B 13 01 8B 60 04 37 18 02 18 16"


def test_mbus_reference_frame_and_helpers():
    d = mbus.decode_hex(bytes.fromhex(MBUS_EXAMPLE))
    assert (d["id"], d["manufacturer"], d["medium"], d["address"]) == ("12345678", "PAD", "water", 2)
    r = d["records"]
    assert (r[0]["quantity"], r[0]["value"], r[0]["unit"]) == ("volume", 12.565, "m3")
    assert (r[1]["function"], r[1]["storage"], r[1]["value"], r[1]["unit"]) == ("maximum", 5, 0.113, "m3/h")
    assert (r[2]["value"], r[2]["unit"], r[2]["tariff"], r[2]["subunit"]) == (218370, "Wh", 2, 1)
    assert mbus.manufacturer_code(0x2C2D) == "KAM" and mbus.manufacturer_number("KAM") == 0x2C2D
    assert mbus.short_frame(0x40, 1).hex(" ") == "10 40 01 41 16"  # SND_NKE to address 1
    assert mbus.short_frame(0x5B, 0xFE).hex(" ") == "10 5b fe 59 16"
    assert mbus.decode_date_g(bytes([0xEF, 0x26])) == "2023-06-15"
    assert mbus.decode_datetime_f(bytes([30, 14, 0xEF, 0x26])) == "2023-06-15 14:30"
    assert mbus.bcd_to_int(bytes([0x34, 0x12])) == 1234 and mbus.bcd_to_int(bytes([0x34, 0xF2])) == -234
    sel = mbus.select_frame("1234FFFF")
    assert sel[4:7] == bytes([0x53, 0xFD, 0x52]) and sel[7:11] == bytes([0xFF, 0xFF, 0x34, 0x12])


def heat_meter_payload() -> bytes:
    hdr = bytes.fromhex("78 56 34 12") + (0x2C2D).to_bytes(2, "little") + bytes([0x1B, 0x04, 0x2A, 0x00, 0x00, 0x00])
    recs = (
        bytes.fromhex("0C 06 56 34 12 00")  # energy, 8-digit BCD, kWh -> 123456 kWh
        + bytes.fromhex("0C 14 78 56 34 12")  # volume 10^-2 m3 -> 123456.78 m3
        + bytes.fromhex("0B 2D 50 01 00")  # power 10^2 W, 6-digit BCD -> 15000 W
        + bytes.fromhex("0A 5A 52 06")  # flow temperature 0.1 degC -> 65.2
        + bytes.fromhex("0A 5E 15 04")  # return temperature -> 41.5
        + bytes.fromhex("04 6D") + bytes([30, 14, 0xEF, 0x26])  # date/time type F
        + bytes.fromhex("0C 78 21 43 65 87")  # fabrication number 87654321
    )
    return hdr + recs


class FakeMbusMeter(FakeDevice):
    def __init__(self, primary: int = 5):
        super().__init__(2400, "8N1")
        self.primary = primary
        self.selected = False
        self.buf = b""

    def handle(self, data):
        self.buf += data
        t, n = mbus.parse_telegram(self.buf)
        if t is None:
            if n:
                self.buf = self.buf[n:]
            return
        self.buf = self.buf[n:]
        if self.settings["framing"] != "8E1" or not t.get("checksum_ok"):
            return
        mine = t["a"] == self.primary or (t["a"] == 0xFD and self.selected) or t["a"] == 0xFE
        if t["type"] == "short" and t["c"] == 0x40:
            if t["a"] == 0xFD:
                self.selected = False
            if mine:
                self.reply(b"\xe5")
        elif t["type"] == "short" and t["c"] in (0x5B, 0x7B) and mine:
            self.reply(mbus.long_frame(0x08, self.primary, 0x72, heat_meter_payload()))
        elif t["type"] == "long" and t["c"] in (0x53, 0x73) and t["a"] == 0xFD and t["ci"] == 0x52:
            pat = t["data"][:4][::-1].hex().upper()
            if all(p in ("F", c) for p, c in zip(pat, "12345678")) and t["data"][4:6] in (b"\xff\xff", b"\x2d\x2c"):
                self.selected = True
                self.reply(b"\xe5")
        elif t["type"] == "long" and t["ci"] == 0x51 and mine:
            if t["data"][:2] == b"\x01\x7a":
                self.primary = t["data"][2]
                self.reply(b"\xe5")


def test_mbus_tools(mt):
    m, tb = mt
    dev = FakeMbusMeter(primary=5)
    attach(m, dev, "m1")
    s = tb["mbus_scan"]("m1", first=0, last=8, baudrate=2400, timeout=0.08)
    assert s["found"] == [5] and dev.settings["framing"] == "8E1"
    r = tb["mbus_read"]("m1", address=5)
    assert (r["id"], r["manufacturer"], r["medium"]) == ("12345678", "KAM", "heat (outlet)")
    vals = {rec["quantity"]: (rec.get("value"), rec.get("unit")) for rec in r["records"]}
    assert vals["energy"] == (123456000, "Wh")
    assert vals["volume"] == (123456.78, "m3")
    assert vals["power"] == (15000, "W")
    assert vals["flow temperature"] == (65.2, "degC") and vals["return temperature"] == (41.5, "degC")
    assert vals["date and time"][0] == "2023-06-15 14:30"
    assert vals["fabrication number"][0] == 87654321
    assert tb["mbus_select"]("m1", "1234FFFF")["result"] == "selected"
    r2 = tb["mbus_read"]("m1", secondary_id="12345678")
    assert r2["id"] == "12345678"
    assert tb["mbus_select"]("m1", "99999999")["result"] == "none"
    sec = tb["mbus_scan_secondary"]("m1", timeout=0.1)
    assert sec["ids"] == ["12345678"]
    assert tb["mbus_set_primary_address"]("m1", 5, 17)["acknowledged"] and dev.primary == 17
    with pytest.raises(ToolFailure, match="no reply"):
        tb["mbus_read"]("m1", address=5, timeout=0.2)
    assert tb["mbus_decode"](MBUS_EXAMPLE)["manufacturer"] == "PAD"


# ============================================================================= Telnet


def test_telnet_session_refuses_and_accepts():
    s = telnet.TelnetSession()
    data, reply = s.feed(b"\xff\xfd\x18\xff\xfb\x01hi\xff\xff!\r\x00x")
    assert data == b"hi\xff!\rx"
    assert reply == b"\xff\xfc\x18\xff\xfe\x01"  # WONT TTYPE, DONT ECHO
    _, again = s.feed(b"\xff\xfb\x01")  # repeated WILL ECHO: no answer (no negotiation loop)
    assert again == b""
    s2 = telnet.TelnetSession(accept_remote=["ECHO", "SGA"], accept_local=["NAWS", "TTYPE"], window=(132, 40))
    _, rep = s2.feed(b"\xff\xfb\x01\xff\xfd\x1f\xff\xfd\x18")
    assert rep == b"\xff\xfd\x01" + b"\xff\xfb\x1f\xff\xfa\x1f\x00\x84\x00\x28\xff\xf0" + b"\xff\xfb\x18"
    _, rep = s2.feed(b"\xff\xfa\x18\x01\xff")  # SB split across reads
    assert rep == b""
    _, rep = s2.feed(b"\xf0")
    assert rep == b"\xff\xfa\x18\x00VT100\xff\xf0"
    assert telnet.escape(b"a\xffb") == b"a\xff\xffb"


class FakeTelnetServer(FakeDevice):
    kind = "tcp"

    def __init__(self):
        super().__init__()
        self.got = b""
        self.reply(b"\xff\xfd\x18\xff\xfb\x01\xff\xfb\x03Welcome\r\nlogin: ")

    def describe(self):
        return {"kind": "tcp", "host": "fake", "port": 23}

    def handle(self, data):
        self.got += data
        if self.got.endswith(b"admin\r\n"):
            self.reply(b"Password: ")


def test_telnet_transact(mt):
    m, tb = mt
    dev = FakeTelnetServer()
    attach(m, dev, "t1")
    r = tb["telnet_transact"]("t1", until="login: ")
    assert r["text"] == "Welcome\r\nlogin: "
    assert dev.got == b"\xff\xfc\x18\xff\xfe\x01\xff\xfe\x03"
    assert "server: DO TTYPE" in r["negotiation"] and "we: WONT TTYPE" in r["negotiation"]
    r = tb["telnet_transact"]("t1", text="admin", until="Password: ")
    assert r["text"] == "Password: " and dev.got.endswith(b"admin\r\n")


# ============================================================================= recogniser


def test_recognizer_finds_each_protocol():
    hart_cap = hart.build_frame(1, b"", bytes.fromhex(FakeHart.LONG)) + hart.build_frame(1, bytes([0, 0, 12]) + bytes.fromhex("41466666"), bytes.fromhex(FakeHart.LONG), frame_type=hart.ACK)
    mbus_cap = mbus.short_frame(0x5B, 5) + mbus.long_frame(0x08, 5, 0x72, heat_meter_payload())
    body = IEC_DATA.encode() + b"\x03"
    iec_cap = b"/?!\r\n/ISk5MT174-0001\r\n\x06050\r\n\x02" + body + bytes([iec62056.bcc(body)])
    sdi_cap = b"0I!013ACMECORPSENS01100SN123\r\n0M!00012\r\n0\r\n0D0!0+3.14-2.5\r\n"
    d = b"\x12\x34"
    lin_cap = (b"\x00\x55\x50" + d + bytes([lin.checksum(d, 0x50)])) * 3
    pro_cap = dmx512.pro_message(6, bytes(25)) * 2
    raw_dmx = (b"\x00\x00" + bytes(range(1, 41))) * 5
    tel_cap = b"\xff\xfd\x18\xff\xfd\x20\xff\xfb\x01login: "
    cases = {
        "HART": hart_cap,
        "M-Bus (EN 13757)": mbus_cap,
        "IEC 62056-21 (meter readout)": iec_cap,
        "SDI-12": sdi_cap,
        "LIN": lin_cap,
        "Enttec DMX USB Pro API": pro_cap,
        "DMX512 (raw, break read as 0x00)": raw_dmx,
        "Telnet negotiation": tel_cap,
    }
    for name, cap in cases.items():
        found = [r["protocol"] for r in recognize(cap)]
        assert name in found, (name, found)
    r = {x["protocol"]: x for x in recognize(mbus_cap)}["M-Bus (EN 13757)"]
    assert r["examples"][1]["decoded"]["manufacturer"] == "KAM"
    i = {x["protocol"]: x for x in recognize(iec_cap)}["IEC 62056-21 (meter readout)"]
    assert i["confidence"] == "high" and i["data_blocks"] == 1


def test_recognizer_quiet_on_other_traffic():
    from wirepilot.analysis import analyze_bytes
    from wirepilot.protocols import modbus

    req = modbus.rtu_frame(1, modbus.pdu_read(3, 0, 10))
    rsp = modbus.rtu_frame(1, bytes([3, 20]) + bytes(20))
    assert recognize((req + rsp) * 10) == []
    assert recognize(bytes([0x00, 0xFF, 0xF8, 0x80] * 10)) == []
    assert recognize(b"Hello world! This is plain text.\r\n" * 5) == []
    assert recognize(b"$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47\r\n" * 3) == []
    # hooked into analysis.analyze_bytes via its recognizer list
    a = analyze_bytes(mbus.long_frame(0x08, 5, 0x72, heat_meter_payload()))
    assert any(x["protocol"] == "M-Bus (EN 13757)" for x in a["detected"])


def test_all_tools_have_docstrings(mt):
    _, tb = mt
    prefixes = ("hart_", "gpib_", "xmodem_", "ymodem_", "dmx_", "sdi12_", "lin_", "iec62056_", "mbus_", "telnet_")
    mine = [n for n in tb if n.startswith(prefixes)]
    assert len(mine) >= 35
    for n in mine:
        assert (tb[n].__doc__ or "").strip(), n
