"""Ethernet PLC protocols (S7comm, FINS, MC protocol, ADS) against in-process fake servers.

The fake servers bind to 127.0.0.1 on ephemeral ports and answer just enough of each
protocol. Fixed byte sequences are cited where they come from a reference; the fakes
themselves are written from the same protocol description as the clients, so they test
framing, splitting and error paths, not conformance with real PLCs.
"""

from __future__ import annotations

import socket
import struct
import threading

import pytest

from wirepilot.connection import ConnectionManager
from wirepilot.protocols import ads as adsp
from wirepilot.protocols import fins as finsp
from wirepilot.protocols import mcprotocol as mcp
from wirepilot.protocols import s7comm as s7
from wirepilot.tools import ToolFailure, build_toolbox


@pytest.fixture
def tb():
    m = ConnectionManager()
    yield build_toolbox(m)
    m.close_all()


# =========================================================================== fake server plumbing


class FakeTcp:
    """Threaded TCP server. framer(buf) -> frame length or None; handler(frame, state) -> reply
    bytes, b"" (no reply) or None (close the connection)."""

    def __init__(self, framer, handler):
        self.framer = framer
        self.handler = handler
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.received: list[bytes] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                c, _ = self.sock.accept()
            except OSError:
                continue
            threading.Thread(target=self._client, args=(c,), daemon=True).start()

    def _client(self, c):
        c.settimeout(0.2)
        buf = b""
        state: dict = {}
        try:
            while not self._stop.is_set():
                try:
                    chunk = c.recv(65536)
                except socket.timeout:
                    continue
                if not chunk:
                    return
                buf += chunk
                while True:
                    n = self.framer(buf)
                    if not n or len(buf) < n:
                        break
                    frame, buf = buf[:n], buf[n:]
                    self.received.append(frame)
                    reply = self.handler(frame, state)
                    if reply is None:
                        return
                    if reply:
                        c.sendall(reply)
        finally:
            c.close()

    def close(self):
        self._stop.set()
        self.sock.close()


class FakeUdp:
    def __init__(self, handler):
        self.handler = handler
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.received: list[bytes] = []
        self._stop = threading.Event()
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(65536)
            except OSError:
                continue
            self.received.append(data)
            reply = self.handler(data)
            if reply:
                self.sock.sendto(reply, addr)

    def close(self):
        self._stop.set()
        self.sock.close()


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


# =========================================================================== S7 fake


class FakeS7:
    """S7-300-like CPU: answers rack 0 slot 2 only, negotiates PDU 240."""

    def __init__(self, slot: int = 2, pdu: int = 240):
        self.slot = slot
        self.pdu = pdu
        self.db = {1: bytearray(1000)}
        self.areas = {0x83: bytearray(256), 0x81: bytearray(64), 0x82: bytearray(64)}
        self.timers = [0] * 64
        self.counters = [0] * 64
        self.server = FakeTcp(self._framer, self._handle)
        self.port = self.server.port
        self.szl_requests: list[bytes] = []

    @staticmethod
    def _framer(buf):
        return struct.unpack(">H", buf[2:4])[0] if len(buf) >= 4 else None

    def _handle(self, frame, st):
        p = frame[4:]
        if p[1] == 0xE0:
            params = p[7:]
            i, rt = 0, None
            while i < len(params):
                code, ln = params[i], params[i + 1]
                if code == 0xC2:
                    rt = struct.unpack(">H", params[i + 2 : i + 4])[0]
                i += 2 + ln
            if rt != (0x0100 | self.slot):
                return s7.tpkt(bytes([6, 0x80, 0, 1, 0, 1, 0]))  # disconnect request
            body = bytes([0xD0, 0x00, 0x01, 0x00, 0x01, 0x00]) + params
            return s7.tpkt(bytes([len(body)]) + body)
        pdu = p[3:]
        rosctr = pdu[1]
        ref, plen, dlen = struct.unpack(">HHH", pdu[4:10])
        param, data = pdu[10 : 10 + plen], pdu[10 + plen : 10 + plen + dlen]
        if rosctr == 7:
            self.szl_requests.append(frame)
            return self._szl(ref, param, data, st)
        if param[0] == 0xF0:
            asked = struct.unpack(">H", param[6:8])[0]
            return self._ack(ref, struct.pack(">BBHHH", 0xF0, 0, 1, 1, min(asked, self.pdu)))
        if param[0] == 0x04:
            return self._read(ref, param)
        if param[0] == 0x05:
            return self._write(ref, param, data)
        return self._ack(ref, param[:2], b"", 0x84, 0x04)

    def _ack(self, ref, param, data=b"", ec=0, code=0):
        return s7.cotp_dt(struct.pack(">BBHHHHBB", 0x32, 3, 0, ref, len(param), len(data), ec, code) + param + data)

    def _items(self, param):
        out = []
        for k in range(param[1]):
            it = param[2 + 12 * k : 14 + 12 * k]
            ts = it[3]
            ln, db = struct.unpack(">HH", it[4:8])
            area = it[8]
            addr = int.from_bytes(it[9:12], "big")
            out.append((ts, ln, db, area, addr))
        return out

    def _mem(self, area, db):
        if area == 0x84:
            return self.db.get(db)
        return self.areas.get(area)

    def _read(self, ref, param):
        items = self._items(param)
        if any(db == 99 and area == 0x84 for _, _, db, area, _ in items):
            return self._ack(ref, param[:2], b"", 0x81, 0x04)  # like PUT/GET disabled
        data = b""
        for n, (ts, ln, db, area, addr) in enumerate(items):
            last = n == len(items) - 1
            if area in (0x1C, 0x1D):
                arr = self.timers if area == 0x1D else self.counters
                payload = b"".join(struct.pack(">H", arr[addr + i]) for i in range(ln))
                data += bytes([0xFF, 0x09]) + struct.pack(">H", len(payload)) + payload
                continue
            mem = self._mem(area, db)
            if mem is None:
                data += bytes([0x0A, 0x00, 0x00, 0x00])
                continue
            if ts == 0x01:
                byte, bit = addr >> 3, addr & 7
                if byte >= len(mem):
                    data += bytes([0x05, 0, 0, 0])
                    continue
                data += bytes([0xFF, 0x03, 0x00, 0x01, (mem[byte] >> bit) & 1])
                if not last:
                    data += b"\x00"
                continue
            start = addr >> 3
            if start + ln > len(mem):
                data += bytes([0x05, 0, 0, 0])
                continue
            payload = bytes(mem[start : start + ln])
            data += bytes([0xFF, 0x04]) + struct.pack(">H", ln * 8) + payload
            if ln % 2 and not last:
                data += b"\x00"
        assert len(data) + 14 <= self.pdu, "fake: client sent a request whose reply exceeds the PDU"
        return self._ack(ref, param[:2], data)

    def _write(self, ref, param, data):
        items = self._items(param)
        codes = b""
        i = 0
        for n, (ts, ln, db, area, addr) in enumerate(items):
            dts = data[i + 1]
            bl = struct.unpack(">H", data[i + 2 : i + 4])[0]
            nbytes = 1 if dts == 0x03 else ((bl + 7) // 8 if dts == 0x04 else bl)
            payload = data[i + 4 : i + 4 + nbytes]
            i += 4 + nbytes + (nbytes % 2 if n < len(items) - 1 else 0)
            mem = self._mem(area, db)
            if mem is None:
                codes += b"\x0A"
                continue
            if ts == 0x01:
                byte, bit = addr >> 3, addr & 7
                mem[byte] = (mem[byte] & ~(1 << bit)) | ((payload[0] & 1) << bit)
            else:
                start = addr >> 3
                if start + len(payload) > len(mem):
                    codes += b"\x05"
                    continue
                mem[start : start + len(payload)] = payload
            codes += b"\xFF"
        return self._ack(ref, param[:2], codes)

    def _szl_payload(self, szl_id):
        if szl_id == 0x0011:
            recs = [
                struct.pack(">H", 1) + b"6ES7 315-2EH14-0AB0 " + b"\x00\xc0\x00\x01\x00\x01",
                struct.pack(">H", 6) + b"6ES7 315-2EH14-0AB0 " + b"\x00\xc0\x00\x01\x00\x01",
                struct.pack(">H", 7) + b"                    " + b"\x00\xc0\x56\x03\x02\x06",
            ]
            return struct.pack(">HHHH", 0x0011, 0, 28, len(recs)) + b"".join(recs)
        if szl_id == 0x001C:
            names = {1: b"S7300/ET200M station_1", 2: b"PLC_1", 4: b"Original Siemens Equipment", 5: b"S C-X4U421302009", 7: b"CPU 315-2 PN/DP"}
            recs = [struct.pack(">H", k) + v.ljust(32, b"\x00") for k, v in names.items()]
            return struct.pack(">HHHH", 0x001C, 0, 34, len(recs)) + b"".join(recs)
        if szl_id == 0x0424:
            rec = bytes([0x43, 0x02, 0xFF, 0x48]) + bytes(16)  # bzu_id 0x48: RUN, previous 4 (STOP)
            return struct.pack(">HHHH", 0x0424, 0, 20, 1) + rec
        return None

    def _szl(self, ref, param, data, st):
        def reply(seq, last, payload, err=0, rc=0xFF):
            prm = bytes([0x00, 0x01, 0x12, 0x08, 0x12, 0x84, 0x01, seq, 0x00, 0x00 if last else 0x01]) + struct.pack(">H", err)
            dat = bytes([rc, 0x09 if rc == 0xFF else 0x00]) + struct.pack(">H", len(payload)) + payload
            return s7.cotp_dt(struct.pack(">BBHHHH", 0x32, 7, 0, ref, len(prm), len(dat)) + prm + dat)

        if param[4] == 0x11:
            szl_id, idx = struct.unpack(">HH", data[4:8])
            payload = self._szl_payload(szl_id)
            if payload is None:
                return reply(0, True, b"", err=0xD209, rc=0x0A)
            if szl_id == 0x001C:  # send in two parts to exercise the continuation request
                cut = 8 + 34 * 2
                st["szl_rest"] = payload[cut:]
                return reply(3, False, payload[:cut])
            return reply(1, True, payload)
        assert param[4] == 0x12 and param[7] == 3, "fake: continuation must echo the sequence number"
        return reply(3, True, st.pop("szl_rest"))

    def close(self):
        self.server.close()


@pytest.fixture
def s7fake():
    f = FakeS7()
    yield f
    f.close()


# =========================================================================== S7 tests


def test_s7_reference_frames():
    # snap7 ISO_CR template (s7_isotcp.cpp / python-snap7): local TSAP 0x0100, remote 0x0102.
    assert s7.cotp_cr(0x0100, s7.remote_tsap(0, 2)).hex() == "0300001611e00000000100c0010ac1020100c2020102"
    # snap7 S7_PN negotiate telegram: PDU ref 0x0400, PDU size 480.
    assert s7.setup_comm_request(0x0400, 480).hex() == "0300001902f08032010000040000080000f0000001000101e0"
    assert s7.remote_tsap(0, 1) == 0x0101 and s7.remote_tsap(0, 1, "op") == 0x0201 and s7.remote_tsap(1, 3, "basic") == 0x0323


def test_s7_address_parser():
    a = s7.parse_address("DB1.DBX0.3")
    assert (a.area, a.db, a.start, a.bit, a.size) == ("DB", 1, 0, 3, "X")
    assert s7.parse_address("db10.dbd4").size == "D"
    assert s7.parse_address("MW10").area == "M" and s7.parse_address("MW10").start == 10
    assert s7.parse_address("M0.1").bit == 1
    assert s7.parse_address("IB0").area == "I" and s7.parse_address("EB0").area == "I"
    assert s7.parse_address("QW4").area == "Q" and s7.parse_address("AW4").area == "Q"
    assert s7.parse_address("T5").area == "T" and s7.parse_address("Z3").area == "C"
    for bad in ("DB1.DBX0.8", "M0", "MW1.2", "XX1"):
        with pytest.raises(ValueError):
            s7.parse_address(bad)
    # read item spec for DB1.DBW2: transport BYTE, 2 bytes, DB 1, area 0x84, bit address 16
    assert s7.address_item(s7.parse_address("DB1.DBW2")).spec().hex() == "120a10020002000184000010"
    assert s7.address_item(s7.parse_address("DB1.DBX0.3")).spec().hex() == "120a10010001000184000003"


def test_s7_decoders():
    assert s7.decode(struct.pack(">f", 12.5), "real", 1) == [12.5]
    assert s7.decode(b"\xff\xfe", "int", 1) == [-2]
    assert s7.decode_s5time(0x2127) == 127 * 1000  # time base 1 s, BCD 127
    assert s7.decode_bcd_counter(0x0042) == 42
    assert s7.decode_s7_string(b"\x0a\x03abc\x00")["text"] == "abc"


def test_s7_plan_reads_respects_pdu():
    items = [s7.ReadItem(0x84, 1, 0, 500)] + [s7.ReadItem(0x83, 0, i, 2) for i in range(25)]
    reqs = s7.plan_reads(items, 240)
    for r in reqs:
        assert len(r) <= s7.MAX_ITEMS
        assert 12 + 12 * len(r) <= 240
        assert 14 + sum(4 + c.reply_bytes + (c.reply_bytes & 1) for _, c in r) <= 240
    assert sum(c.length for idx, c in (x for r in reqs for x in r) if idx == 0) == 500


def test_s7_session_read_write(tb, s7fake):
    c = tb["open_tcp"]("127.0.0.1", s7fake.port)["connection"]
    with pytest.raises(ToolFailure, match="s7_connect first"):
        tb["s7_read"](c, "MW0")
    r = tb["s7_connect"](c, rack=0, slot=2)
    assert r["pdu_size"] == 240 and r["remote_tsap"] == "0x0102"

    s7fake.db[1][4:8] = struct.pack(">f", 21.75)
    s7fake.db[1][0] = 0b0000_1000
    s7fake.areas[0x83][10:12] = struct.pack(">h", -5)
    assert tb["s7_read"](c, "DB1.DBD4", dtype="real")["value"] == 21.75
    assert tb["s7_read"](c, "DB1.DBX0.3")["value"] is True
    assert tb["s7_read"](c, "DB1.DBX0.2")["value"] is False
    assert tb["s7_read"](c, "MW10", dtype="int")["value"] == -5

    tb["s7_write"](c, "DB1.DBW20", [1, 2, 3], dtype="int")
    assert tb["s7_read"](c, "DB1.DBW20", count=3, dtype="int")["values"] == [1, 2, 3]
    tb["s7_write"](c, "M1.7", True)
    assert s7fake.areas[0x83][1] == 0x80
    tb["s7_write"](c, "DB1.DBD100", 3.5, dtype="real")
    assert struct.unpack(">f", bytes(s7fake.db[1][100:104]))[0] == 3.5

    # a large read is split by the PDU size (240 -> 222 bytes per item)
    s7fake.db[1][:] = bytes(i & 0xFF for i in range(1000))
    r = tb["s7_read"](c, "DB1.DBB0", count=600, dtype="hex")
    assert bytes.fromhex(r["bytes"].replace(" ", "")) == bytes(i & 0xFF for i in range(600))
    assert len(r["frames"]["frames"]) == 3
    # large write split too
    tb["s7_write"](c, "DB1.DBB0", list(range(250)), dtype="byte")
    assert bytes(s7fake.db[1][:250]) == bytes(range(250))

    # timers / counters
    s7fake.timers[5] = 0x2127
    s7fake.counters[3] = 0x0042
    assert tb["s7_read"](c, "T5")["values_ms"] == [127000]
    assert tb["s7_read"](c, "C3")["values"] == [42]


def test_s7_multi_and_errors(tb, s7fake):
    c = tb["open_tcp"]("127.0.0.1", s7fake.port)["connection"]
    tb["s7_connect"](c, slot=2)
    s7fake.areas[0x81][0] = 0x55
    addrs = ["IB0", "DB2.DBW0", "DB1.DBW998", "M0.0"] + [f"MB{i}" for i in range(24)]
    r = tb["s7_read_multi"](c, addrs)
    items = r["items"]
    assert items[0]["value"] == 0x55
    assert not items[1]["ok"] and "0x0A" in items[1]["error"] and "does not exist" in items[1]["error"]
    assert items[2]["ok"]
    assert len(r["frames"]["frames"]) == 2  # 28 items, max 20 per request
    with pytest.raises(ToolFailure, match="address out of range"):
        tb["s7_read"](c, "DB1.DBD998")
    with pytest.raises(ToolFailure, match="PUT/GET"):
        tb["s7_read"](c, "DB99.DBW0")


def test_s7_szl_cpu_info(tb, s7fake):
    c = tb["open_tcp"]("127.0.0.1", s7fake.port)["connection"]
    tb["s7_connect"](c, slot=2)
    info = tb["s7_cpu_info"](c)
    assert info["order"]["order_number"] == "6ES7 315-2EH14-0AB0"
    assert info["order"]["firmware"] == "V3.2.6"
    assert info["component"]["module_type_name"] == "CPU 315-2 PN/DP"
    assert info["component"]["serial_number"] == "S C-X4U421302009"
    assert info["state"]["state"] == "RUN" and info["state"]["run"]
    # first SZL request equals snap7's S7_SZL_FIRST template (ID 0x0011, index 0) apart from the PDU reference
    first = s7fake.szl_requests[0]
    tmpl = bytes.fromhex("0300002102f080320700000500000800080001120411440100ff09000400110000")
    assert first[:11] == tmpl[:11] and first[13:] == tmpl[13:]
    with pytest.raises(ToolFailure, match="SZL"):
        tb["s7_read_szl"](c, 0x0132, 4)


def test_s7_wrong_slot_and_identify(tb, s7fake):
    c = tb["open_tcp"]("127.0.0.1", s7fake.port)["connection"]
    with pytest.raises(ToolFailure, match="refused the COTP"):
        tb["s7_connect"](c, slot=1)
    r = tb["s7_identify"]("127.0.0.1", port=s7fake.port)
    assert r["found"] and r["slot"] == 2
    assert r["order"]["order_number"].startswith("6ES7 315")
    assert r["tried"][0]["slot"] == 1 and "refused" in r["tried"][0]["error"]


# =========================================================================== FINS fake


class FinsMemory:
    WORD_AREAS = {0x82: 32768, 0xB0: 6144, 0xB1: 512, 0xB2: 1536, 0xB3: 960, 0x89: 0x8000 + 4096}
    BIT_TO_WORD = {0x02: 0x82, 0x30: 0xB0, 0x31: 0xB1, 0x32: 0xB2, 0x33: 0xB3}

    def __init__(self):
        self.mem = {k: [0] * n for k, n in self.WORD_AREAS.items()}

    def process(self, frame: bytes) -> bytes:
        hdr = frame[:10]
        mrc, src = frame[10], frame[11]
        params = frame[12:]
        rsp_hdr = bytes([0xC0, 0, 2, hdr[6], hdr[7], hdr[8], hdr[3], hdr[4], hdr[5], hdr[9], mrc, src])
        end, data = (0, 0), b""
        if (mrc, src) == (1, 1) or (mrc, src) == (1, 2):
            code, word, bit, count = struct.unpack(">BHBH", params[:6])
            is_bit = code in self.BIT_TO_WORD
            area = self.BIT_TO_WORD.get(code, code)
            if area not in self.mem:
                end = (0x11, 0x01)
            elif word + (0 if is_bit else count) > len(self.mem[area]):
                end = (0x11, 0x03)
            elif mrc == 1 and src == 1:
                if is_bit:
                    data = bytes((self.mem[area][word] >> (bit + i)) & 1 for i in range(count))
                else:
                    data = b"".join(struct.pack(">H", w) for w in self.mem[area][word : word + count])
            else:
                payload = params[6:]
                if is_bit:
                    for i, b in enumerate(payload[:count]):
                        w = self.mem[area][word]
                        self.mem[area][word] = (w & ~(1 << (bit + i))) | ((b & 1) << (bit + i))
                else:
                    for i in range(count):
                        self.mem[area][word + i] = struct.unpack(">H", payload[2 * i : 2 * i + 2])[0]
        elif (mrc, src) == (5, 1):
            data = b"CJ2M-CPU31".ljust(20, b" ") + b"02.01".ljust(20, b" ") + bytes(10)
        elif (mrc, src) == (6, 1):
            data = bytes([0x01, 0x02]) + struct.pack(">HHHH", 0, 0x0001, 0, 0) + b"".ljust(16, b" ")
        else:
            end = (0x04, 0x01)
        return rsp_hdr + bytes(end) + data


@pytest.fixture
def finsfake():
    mem = FinsMemory()
    udp = FakeUdp(mem.process)

    def framer(buf):
        return 8 + struct.unpack(">I", buf[4:8])[0] if len(buf) >= 8 else None

    def handler(frame, st):
        ln, cmd, err = struct.unpack(">III", frame[4:16])
        if cmd == 0:
            client = struct.unpack(">I", frame[16:20])[0] or 0x0B
            return finsp.tcp_wrap(1, struct.pack(">II", client, 0x01))
        if cmd == 2:
            return finsp.tcp_wrap(2, mem.process(frame[16:]))
        return finsp.tcp_wrap(3, b"", 3)

    tcp = FakeTcp(framer, handler)
    yield mem, udp, tcp
    udp.close()
    tcp.close()


def test_fins_reference_frames():
    # FINS/TCP node address data send with client node 0 (auto), per the CS/CJ Ethernet manual W421.
    assert finsp.tcp_node_request(0).hex() == "46494e530000000c000000000000000000000000"
    nodes = finsp.FinsNodes(da1=1, sa1=10)
    a = finsp.parse_address("D100")
    frame = finsp.command(nodes, 1, 0x01, 0x01, finsp.memory_read_params(a.code, a.word, 0, 10))
    # ICF RSV GCT DNA DA1 DA2 SNA SA1 SA2 SID | 0101 | area 82, address 0064, bit 00, count 000A
    assert frame.hex() == "80000200010000" + "0a0001" + "0101" + "82006400000a"


def test_fins_address_parser():
    assert finsp.parse_address("D100").code == 0x82
    a = finsp.parse_address("CIO0.05")
    assert (a.code, a.word, a.bit) == (0x30, 0, 5)
    assert finsp.parse_address("0.05").code == 0x30
    assert finsp.parse_address("W10").code == 0xB1 and finsp.parse_address("W10.03").code == 0x31
    assert finsp.parse_address("H5").code == 0xB2 and finsp.parse_address("A100").code == 0xB3
    assert finsp.parse_address("C5").wire_word == 0x8005
    assert finsp.parse_address("E2_100").code == 0xA2
    with pytest.raises(ValueError):
        finsp.parse_address("D100.16")
    with pytest.raises(ValueError):
        finsp.parse_address("Q1")
    assert "address range error" in finsp.end_code_text(0x11, 0x03)
    assert "fatal CPU error" in finsp.end_code_text(0x00, 0x40)


def test_fins_udp_session(tb, finsfake):
    mem, udp, _ = finsfake
    c = tb["open_udp"]("127.0.0.1", udp.port)["connection"]
    tb["fins_setup"](c, plc_node=1, our_node=10)
    mem.mem[0x82][100:102] = [0x0000, 0x4148]  # 12.5 as float32, low word first
    r = tb["fins_read"](c, "D100", count=2, dtype="float32")
    assert r["words"] == [0, 0x4148] and r["decoded"] == [12.5]
    tb["fins_write"](c, "D200", [1, 2, 3])
    assert mem.mem[0x82][200:203] == [1, 2, 3]
    tb["fins_write"](c, "W10.03", True)
    assert mem.mem[0xB1][10] == 0x0008
    assert tb["fins_read"](c, "W10.03")["bits"] == [True]
    info = tb["fins_controller_info"](c)
    assert info["controller"]["model"] == "CJ2M-CPU31"
    assert info["status"]["status"] == "run" and info["status"]["mode"] == "MONITOR"
    with pytest.raises(ToolFailure, match="address range error"):
        tb["fins_read"](c, "D32767", count=5)
    assert udp.received[0][4] == 1 and udp.received[0][7] == 10  # DA1, SA1


def test_fins_tcp_session(tb, finsfake):
    mem, _, tcp = finsfake
    c = tb["open_tcp"]("127.0.0.1", tcp.port)["connection"]
    r = tb["fins_setup"](c)
    assert r["handshake"] == {"client_node": 0x0B, "server_node": 1}
    mem.mem[0xB0][0] = 0x1234
    assert tb["fins_read"](c, "CIO0")["words"] == [0x1234]
    # the FINS frame carries the nodes from the handshake
    fins_frame = tcp.received[1][16:]
    assert fins_frame[4] == 1 and fins_frame[7] == 0x0B


def test_fins_no_reply_message(tb):
    port = free_port()
    c = tb["open_udp"]("127.0.0.1", port)["connection"]
    tb["fins_setup"](c, plc_node=1, our_node=2)
    with pytest.raises(ToolFailure, match="local_port=9600"):
        tb["fins_read"](c, "D0", timeout=0.3)


# =========================================================================== MC fake


class FakeMc:
    def __init__(self, ascii: bool = False, xy_octal: bool = False):
        self.ascii = ascii
        self.xy_octal = xy_octal  # iQ-F (FX5): X/Y numbers are octal
        self.words: dict[tuple[int, int], int] = {}
        self.bits: dict[tuple[int, int], bool] = {}
        self.server = FakeTcp(self._framer, self._handle)
        self.port = self.server.port

    def _framer(self, buf):
        if self.ascii:
            return 18 + int(buf[14:18], 16) if len(buf) >= 18 else None
        return 9 + struct.unpack("<H", buf[7:9])[0] if len(buf) >= 9 else None

    def _bit_dev(self, code):
        return code in {v[0] for v in mcp.DEVICES.values() if v[3]}

    def _get_word(self, code, n):
        if self._bit_dev(code):
            return sum(int(self.bits.get((code, n + i), False)) << i for i in range(16))
        return self.words.get((code, n), 0)

    def _handle(self, frame, st):
        if self.ascii:
            return self._handle_ascii(frame)
        if frame[:2] != b"\x50\x00":
            return b""
        cmd, sub = struct.unpack("<HH", frame[11:15])
        d = frame[15:]
        end, out = 0, b""
        if cmd in (0x0401, 0x1401):
            ext = sub in (2, 3)
            if ext:
                n, code = struct.unpack("<IH", d[:6])
                d = d[6:]
            else:
                n, code = int.from_bytes(d[:3], "little"), d[3]
                d = d[4:]
            count = struct.unpack("<H", d[:2])[0]
            payload = d[2:]
            bit_unit = sub in (1, 3)
            if code not in {v[0] for v in mcp.DEVICES.values()} or n + count > 12288:
                end = 0xC056
            elif cmd == 0x0401 and bit_unit:
                out = mcp.pack_bits([self.bits.get((code, n + i), False) for i in range(count)])
            elif cmd == 0x0401:
                out = b"".join(struct.pack("<H", self._get_word(code, n + i)) for i in range(count))
            elif bit_unit:
                for i, v in enumerate(mcp.unpack_bits(payload, count)):
                    self.bits[(code, n + i)] = v
            else:
                for i in range(count):
                    self.words[(code, n + i)] = struct.unpack("<H", payload[2 * i : 2 * i + 2])[0]
        elif cmd == 0x0403:
            nw, nd = d[0], d[1]
            specs = [d[2 + 4 * i : 6 + 4 * i] for i in range(nw + nd)]
            for i, sp in enumerate(specs):
                n, code = int.from_bytes(sp[:3], "little"), sp[3]
                if i < nw:
                    out += struct.pack("<H", self._get_word(code, n))
                else:
                    out += struct.pack("<HH", self._get_word(code, n), self._get_word(code, n + 1))
        elif cmd == 0x0101:
            out = b"Q03UDVCPU".ljust(16, b" ") + struct.pack("<H", 0x0366)
        else:
            end = 0xC059
        if end:
            out = b"\x00\xff\xff\x03\x00" + frame[11:15]
        body = struct.pack("<H", end) + out
        return b"\xD0\x00\x00\xFF\xFF\x03\x00" + struct.pack("<H", len(body)) + body

    def _handle_ascii(self, frame):
        t = frame.decode()
        cmd, sub = int(t[22:26], 16), int(t[26:30], 16)
        d = t[30:]
        end, out = 0, ""
        codes = {v[1]: v[0] for v in mcp.DEVICES.values()}
        if cmd in (0x0401, 0x1401):
            code = codes[d[:2]]
            name = [k for k, v in mcp.DEVICES.items() if v[0] == code][0]
            base = 8 if self.xy_octal and name in ("X", "Y") else mcp.DEVICES[name][2]
            n = int(d[2:8], base)
            count = int(d[8:12], 16)
            payload = d[12:]
            if cmd == 0x0401 and sub == 1:
                out = "".join("1" if self.bits.get((code, n + i)) else "0" for i in range(count))
            elif cmd == 0x0401:
                out = "".join(f"{self._get_word(code, n + i):04X}" for i in range(count))
            elif sub == 1:
                for i in range(count):
                    self.bits[(code, n + i)] = payload[i] == "1"
            else:
                for i in range(count):
                    self.words[(code, n + i)] = int(payload[4 * i : 4 * i + 4], 16)
        elif cmd == 0x0101:
            out = "FX5U-32MR/ES".ljust(16) + "4A21"
        else:
            end = 0xC059
        body = f"{end:04X}" + out
        return f"D00000FF03FF00{len(body):04X}".encode() + body.encode()

    def close(self):
        self.server.close()


def test_mc_reference_frames():
    # MELSEC Communication Protocol Reference Manual, 3E binary batch read example: D100, 3 points.
    d = mcp.parse_device("D100")
    assert mcp.frame_3e(0x0401, 0, mcp.device_spec(d) + struct.pack("<H", 3)).hex() == "500000ffff03000c00100001040000640000a80300"
    # same request in ASCII code
    assert mcp.frame_3e_ascii(0x0401, 0, mcp.device_spec_ascii(d) + "0003") == b"500000FF03FF000018001004010000D*0001000003"
    assert mcp.pack_bits([True, False, True]) == b"\x10\x10"
    assert mcp.unpack_bits(b"\x10\x01", 4) == [True, False, False, True]


def test_mc_device_parser():
    assert mcp.parse_device("X1F").number == 0x1F
    assert mcp.parse_device("Y20").number == 0x20
    assert mcp.parse_device("X17", "fx5").number == 15  # octal on iQ-F
    with pytest.raises(ValueError, match="octal"):
        mcp.parse_device("X18", "fx5")
    assert mcp.parse_device("ZR1000").code == 0xB0 and mcp.parse_device("ZR1000").number == 1000
    assert mcp.parse_device("SM400").code == 0x91 and mcp.parse_device("TN5").code == 0xC2
    assert mcp.parse_device("W1A").number == 0x1A
    with pytest.raises(ValueError):
        mcp.parse_device("Q100")


def test_mc_binary_session(tb):
    f = FakeMc()
    try:
        c = tb["open_tcp"]("127.0.0.1", f.port)["connection"]
        tb["mc_write"](c, "D100", [10, 20, 0xFFFF])
        r = tb["mc_read"](c, "D100", count=3, dtype="int16")
        assert r["words"] == [10, 20, 0xFFFF] and r["decoded"] == [10, 20, -1]
        tb["mc_write"](c, "M5", [True, False, True], unit="bit")
        assert tb["mc_read"](c, "M5", count=3, unit="bit")["bits"] == [True, False, True]
        assert tb["mc_read"](c, "M0", count=1)["words"] == [0b10100000]
        f.words[(0xA8, 200)], f.words[(0xA8, 201)] = struct.unpack("<HH", struct.pack("<f", 1.5))
        assert tb["mc_read"](c, "D200", count=2, dtype="float32")["decoded"] == [1.5]
        rr = tb["mc_random_read"](c, words=["D100", "D101"], dwords=["D200"])
        assert rr["words"] == {"D100": 10, "D101": 20}
        assert rr["dwords"]["D200"] == struct.unpack("<I", struct.pack("<f", 1.5))[0]
        assert tb["mc_cpu_model"](c)["model"] == "Q03UDVCPU"
        with pytest.raises(ToolFailure, match="0xC056"):
            tb["mc_read"](c, "D12287", count=5)
        tb["mc_setup"](c, series="iqr")
        assert tb["mc_read"](c, "D100", count=1)["words"] == [10]
        assert f.server.received[-1][13:15] == b"\x02\x00"  # extended subcommand
        assert tb["mc_identify"]("127.0.0.1", ports=[f.port])["model"] == "Q03UDVCPU"
    finally:
        f.close()


def test_mc_ascii_session(tb):
    f = FakeMc(ascii=True, xy_octal=True)
    try:
        c = tb["open_tcp"]("127.0.0.1", f.port)["connection"]
        tb["mc_setup"](c, ascii=True, series="fx5")
        tb["mc_write"](c, "D10", [0x1234, 7])
        assert tb["mc_read"](c, "D10", count=2)["words"] == [0x1234, 7]
        tb["mc_write"](c, "Y10", [True, True], unit="bit")
        assert tb["mc_read"](c, "Y10", count=3, unit="bit")["bits"] == [True, True, False]
        assert f.bits[(0x9D, 8)]  # Y10 octal = 8 on FX5
        assert tb["mc_cpu_model"](c)["model"] == "FX5U-32MR/ES"
    finally:
        f.close()


def test_mc_1e_frame_layout():
    # 1E batch read words D100, 3 points: subheader 01, PC FF, timer 000A, device number, code "D ", count, 00.
    # Layout from memory of the FX3U-ENET manual; not checked against a capture.
    f = mcp.frame_1e(0x01, mcp.parse_device("D100", "fx3"), 3)
    assert f.hex() == "01ff0a0064000000204403" + "00"


# =========================================================================== ADS fake


class FakeAds:
    def __init__(self, routes: set[str]):
        self.routes = routes
        self.netid = "127.0.0.1.1.1"
        self.symbols = {"MAIN.NCOUNTER": ["INT", struct.pack("<h", -7)], "GVL.RTEMP": ["REAL", struct.pack("<f", 23.5)], "MAIN.SNAME": ["STRING(10)", b"hello".ljust(11, b"\x00")]}
        self.handles: dict[int, str] = {}
        self.server = FakeTcp(lambda b: 6 + struct.unpack("<I", b[2:6])[0] if len(b) >= 6 else None, self._handle)
        self.port = self.server.port

    def _reply(self, req: bytes, result: int, payload: bytes = b"") -> bytes:
        h = req[6:38]
        data = struct.pack("<I", result) + payload
        hdr = h[8:16] + h[0:8] + h[16:18] + struct.pack("<HIII", 0x0005, len(data), 0, struct.unpack("<I", h[28:32])[0])
        return struct.pack("<HI", 0, len(hdr) + len(data)) + hdr + data

    def _handle(self, frame, st):
        h = frame[6:38]
        src = adsp.netid_str(h[8:14])
        if src not in self.routes:
            return None  # TwinCAT drops connections without a route
        port = struct.unpack("<H", h[6:8])[0]
        cmd = struct.unpack("<H", h[16:18])[0]
        d = frame[38:]
        if port not in (851, 10000):
            return self._reply(frame, 0x0006)
        if cmd == 1:
            name = b"Plc30 App" if port == 851 else b"TwinCAT System"
            return self._reply(frame, 0, bytes([3, 1]) + struct.pack("<H", 4024) + name.ljust(16, b"\x00"))
        if cmd == 4:
            return self._reply(frame, 0, struct.pack("<HH", 5, 0))
        if cmd == 9:
            ig, io, rlen, wlen = struct.unpack("<IIII", d[:16])
            name = d[16 : 16 + wlen].rstrip(b"\x00").decode().upper()
            if name not in self.symbols:
                return self._reply(frame, 0x0710)
            if ig == 0xF003:
                hnd = len(self.handles) + 0x100
                self.handles[hnd] = name
                return self._reply(frame, 0, struct.pack("<I", 4) + struct.pack("<I", hnd))
            if ig == 0xF009:
                t, v = self.symbols[name]
                nb, tb_ = name.encode(), t.encode()
                entry = struct.pack("<6I", 0, 0x4040, 0x10, len(v), 2, 8) + struct.pack("<3H", len(nb), len(tb_), 0) + nb + b"\x00" + tb_ + b"\x00" + b"\x00"
                entry = struct.pack("<I", len(entry)) + entry[4:]
                return self._reply(frame, 0, struct.pack("<I", len(entry)) + entry)
        if cmd == 2:
            ig, io, ln = struct.unpack("<III", d[:12])
            if ig == 0xF005 and io in self.handles:
                v = self.symbols[self.handles[io]][1][:ln]
                return self._reply(frame, 0, struct.pack("<I", len(v)) + v)
            return self._reply(frame, 0x0702)
        if cmd == 3:
            ig, io, ln = struct.unpack("<III", d[:12])
            if ig == 0xF005 and io in self.handles:
                self.symbols[self.handles[io]][1] = d[12 : 12 + ln]
                return self._reply(frame, 0)
            if ig == 0xF006:
                self.handles.pop(struct.unpack("<I", d[12:16])[0], None)
                return self._reply(frame, 0)
            return self._reply(frame, 0x0702)
        return self._reply(frame, 0x0701)

    def close(self):
        self.server.close()


def test_ads_frame_layout():
    addr = adsp.AmsAddr("192.168.1.20.1.1", 851, "192.168.1.5.1.1", 32905)
    f = adsp.ams_frame(addr, adsp.CMD_READ_STATE, b"", 1)
    # AMS/TCP header (reserved 0, length 32) + 32-byte AMS header, all little-endian
    assert f.hex() == "000020000000" + "c0a801140101" + "5303" + "c0a801050101" + "8980" + "0400" + "0400" + "00000000" + "00000000" + "01000000"
    p = adsp.parse_ams(f)
    assert p.target_netid == "192.168.1.20.1.1" and p.target_port == 851 and p.command == 4
    with pytest.raises(ValueError):
        adsp.parse_netid("192.168.1.20")
    assert "route" in adsp.error_text(0x0007) and "symbol not found" in adsp.error_text(0x0710)


def test_ads_session(tb):
    local = adsp.netid_from_ip(adsp.local_ip_for("127.0.0.1"))
    f = FakeAds({local})
    try:
        c = tb["open_tcp"]("127.0.0.1", f.port)["connection"]
        s = tb["ads_setup"](c)
        assert s["target"] == "127.0.0.1.1.1:851"
        info = tb["ads_device_info"](c)
        assert info["name"] == "Plc30 App" and info["version"] == "3.1.4024" and info["state"]["ads_state"] == "run"
        assert tb["ads_read_symbol"](c, "MAIN.nCounter")["value"] == -7
        assert tb["ads_read_symbol"](c, "GVL.rTemp", plc_type="REAL")["value"] == 23.5
        assert tb["ads_read_symbol"](c, "MAIN.sName")["value"] == "hello"
        tb["ads_write_symbol"](c, "GVL.rTemp", 30.25)
        assert tb["ads_read_symbol"](c, "GVL.rTemp")["value"] == 30.25
        assert not f.handles  # every handle released
        with pytest.raises(ToolFailure, match="0x0710"):
            tb["ads_read_symbol"](c, "MAIN.nope", plc_type="INT")
        with pytest.raises(ToolFailure, match="target port not found"):
            tb["ads_device_info"](c, port=852)
    finally:
        f.close()


def test_ads_no_route(tb):
    f = FakeAds(set())
    try:
        c = tb["open_tcp"]("127.0.0.1", f.port)["connection"]
        with pytest.raises(ToolFailure, match="no ADS route"):
            tb["ads_device_info"](c, timeout=1.0)
        r = tb["ads_identify"]("127.0.0.1", port=f.port, timeout=1.0)
        assert "route" in r["error"]
    finally:
        f.close()


# =========================================================================== combined identify


def test_plc_identify_all(tb, s7fake, finsfake):
    _, udp, _ = finsfake
    mc = FakeMc()
    local = adsp.netid_from_ip(adsp.local_ip_for("127.0.0.1"))
    ads = FakeAds({local})
    try:
        r = tb["plc_identify"]("127.0.0.1", s7_port=s7fake.port, fins_port=udp.port, mc_ports=[mc.port], ads_port=ads.port, timeout=0.5)
        assert sorted(r["found"]) == ["ads", "fins", "mc", "s7"]
        assert r["results"]["s7"]["component"]["module_type_name"] == "CPU 315-2 PN/DP"
        assert r["results"]["fins"]["controller"]["model"] == "CJ2M-CPU31"
        assert r["results"]["mc"]["model"] == "Q03UDVCPU"
        assert r["results"]["ads"]["port_851"]["name"] == "Plc30 App"
        assert tb["list_connections"]()["connections"] == []  # probes clean up
    finally:
        mc.close()
        ads.close()


def test_plc_identify_nothing_there(tb):
    p = free_port()
    r = tb["plc_identify"]("127.0.0.1", s7_port=p, fins_port=p, mc_ports=[p], ads_port=p, timeout=0.3)
    assert r["found"] == []
    with pytest.raises(ToolFailure, match="unknown protocols"):
        tb["plc_identify"]("127.0.0.1", protocols=["profinet"])


# =========================================================================== library


def test_library_entries_name_existing_tools(tb):
    from wirepilot.library import Library

    lib = Library.load()
    assert not lib.errors
    for pid in ("s7comm", "fins", "mc-protocol", "ads", "srtp"):
        assert pid in lib.protocols
        for name in lib.protocols[pid]["tools"]:
            assert name in tb, (pid, name)
    for did in ("siemens-s7-1200", "siemens-s7-1500", "siemens-s7-300-cp343-1", "siemens-logo-8", "omron-cj2m", "omron-nx1p", "omron-cp1l-e",
                "mitsubishi-iq-r", "mitsubishi-q-qj71e71", "mitsubishi-fx5u", "mitsubishi-fx3u-enet", "beckhoff-cx-twincat3"):
        d = lib.devices[did]
        assert d["verified"] is False and d["first_steps"]
