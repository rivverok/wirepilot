"""Tests for the CAN higher layers (ISO-TP, OBD-II, UDS, J1939, NMEA 2000, DeviceNet, CANopen
extras, ELM327) and the frame recogniser.

Live tests run on python-can's in-process `virtual` interface with fake ECUs/nodes in threads.
The fakes are written independently of the library code (their own minimal ISO-TP, J1939 TP,
DeviceNet fragmentation and LSS logic), so a shared misunderstanding is less likely to pass.
Where possible the frames are taken from public examples (cited at each use).
"""

from __future__ import annotations

import socket
import struct
import threading
import time

import pytest

from wirepilot.connection import ConnectionManager
from wirepilot.protocols import devicenet, elm327, isotp, j1939, nmea2000, obd2, recognize_can, uds
from wirepilot.tools import ToolFailure, build_toolbox

can = pytest.importorskip("can")

# Wikipedia "OBD-II PIDs", service 09 PID 02 example: VIN 1D4GP00R55B123456.
VIN_RESPONSE = bytes.fromhex("49 02 01 31 44 34 47 50 30 30 52 35 35 42 31 32 33 34 35 36".replace(" ", ""))


@pytest.fixture
def tb():
    m = ConnectionManager()
    yield build_toolbox(m)
    m.close_all()


class Node(threading.Thread):
    """A fake CAN node: calls handler(node, msg) for every frame it receives."""

    def __init__(self, channel: str, handler=None, tick=None, tick_s: float = 0.05):
        super().__init__(daemon=True)
        self.bus = can.Bus(interface="virtual", channel=channel)
        self.handler = handler
        self.tick = tick
        self.tick_s = tick_s
        self.stop = threading.Event()
        self.log: list[tuple[float, int, bytes]] = []

    def send(self, can_id: int, data: bytes, ext: bool | None = None) -> None:
        self.bus.send(can.Message(arbitration_id=can_id, data=data, is_extended_id=can_id > 0x7FF if ext is None else ext))

    def recv(self, timeout: float = 1.0, can_id: int | None = None):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            m = self.bus.recv(max(deadline - time.monotonic(), 0.001))
            if m is None:
                return None
            self.log.append((time.monotonic(), m.arbitration_id, bytes(m.data)))
            if can_id is None or m.arbitration_id == can_id:
                return m
        return None

    def run(self) -> None:
        last_tick = 0.0
        try:
            while not self.stop.is_set():
                m = self.bus.recv(0.01)
                if m is not None:
                    self.log.append((time.monotonic(), m.arbitration_id, bytes(m.data)))
                    if self.handler:
                        self.handler(self, m)
                if self.tick and time.monotonic() - last_tick >= self.tick_s:
                    last_tick = time.monotonic()
                    self.tick(self)
        finally:
            self.bus.shutdown()

    def __enter__(self):
        self.start()
        time.sleep(0.05)
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.join(2)


class FakeIsoTpEcu:
    """Independent minimal ISO-TP server. respond(request) -> list of response payloads."""

    def __init__(self, rx_id, tx_id, respond, bs=0, stmin=0, pad=0xAA, ext=None):
        self.rx_id, self.tx_id, self.respond = rx_id, tx_id, respond
        self.bs, self.stmin, self.pad = bs, stmin, pad
        self.ext = ext
        self.requests: list[bytes] = []
        self.fc_received = 0

    def _out(self, node, data):
        node.send(self.tx_id, data.ljust(8, bytes([self.pad])), self.ext)

    def __call__(self, node, m):
        if m.arbitration_id not in (self.rx_id if isinstance(self.rx_id, tuple) else (self.rx_id,)):
            return
        d = bytes(m.data)
        if d[0] >> 4 == 0:
            req = d[1 : 1 + (d[0] & 0xF)]
        elif d[0] >> 4 == 1:
            total = (d[0] & 0xF) << 8 | d[1]
            buf = bytearray(d[2:])
            node.send(self.tx_id, bytes([0x30, self.bs, self.stmin]).ljust(8, bytes([self.pad])), self.ext)
            n = 0
            phys = self.rx_id[-1] if isinstance(self.rx_id, tuple) else self.rx_id
            while len(buf) < total:
                cf = node.recv(1.0, phys)
                assert cf is not None, "tester stopped sending CFs"
                buf.extend(bytes(cf.data)[1:])
                n += 1
                if self.bs and n % self.bs == 0 and len(buf) < total:
                    node.send(self.tx_id, bytes([0x30, self.bs, self.stmin]).ljust(8, bytes([self.pad])), self.ext)
            req = bytes(buf[:total])
        else:
            return
        self.requests.append(bytes(req))
        for rsp in self.respond(bytes(req)) or []:
            self.send_message(node, rsp)

    def send_message(self, node, rsp: bytes) -> None:
        if len(rsp) <= 7:
            self._out(node, bytes([len(rsp)]) + rsp)
            return
        self._out(node, bytes([0x10 | len(rsp) >> 8, len(rsp) & 0xFF]) + rsp[:6])
        pos, sn = 6, 1
        phys = self.rx_id[-1] if isinstance(self.rx_id, tuple) else self.rx_id
        while pos < len(rsp):
            fc = node.recv(1.0, phys)
            assert fc is not None and fc.data[0] >> 4 == 3, "no flow control from tester"
            self.fc_received += 1
            bs, st = fc.data[1], fc.data[2]
            k = 0
            while pos < len(rsp) and (bs == 0 or k < bs):
                if k and st:
                    time.sleep(st / 1000)
                self._out(node, bytes([0x20 | sn]) + rsp[pos : pos + 7])
                pos += 7
                sn = (sn + 1) & 0xF
                k += 1


# ===================================================================== ISO-TP offline


def test_isotp_segment_and_parse_known_frames():
    # Wikipedia "ISO 15765-2" / "OBD-II PIDs": VIN reply split as FF + 2 CFs (classic CAN, 8 bytes).
    frames = isotp.segment(VIN_RESPONSE, padding=None)
    assert frames[0] == bytes.fromhex("1014490201314434")
    assert frames[1] == bytes.fromhex("2147503030523535")
    assert frames[2] == bytes.fromhex("2242313233343536")
    r = isotp.Reassembler()
    out = [r.feed(f) for f in frames]
    assert out[0] == (None, bytes.fromhex("300000cccccccccc"))
    assert out[-1][0] == VIN_RESPONSE
    # single frame with padding; sequence numbers wrap 15 -> 0
    assert isotp.segment(b"\x01\x0c", padding=0x55) == [bytes.fromhex("0201 0c55555555555555".replace(" ", ""))[:8]]
    long = bytes(range(256)) * 2
    fr = isotp.segment(long)
    assert [f[0] for f in fr[15:18]] == [0x2F, 0x20, 0x21]
    r = isotp.Reassembler(block_size=4)
    fcs = [r.feed(f)[1] for f in fr]
    assert sum(1 for fc in fcs if fc) == 1 + (len(fr) - 2) // 4
    # 32-bit length first frame (> 4095 bytes)
    big = bytes(5000)
    ff = isotp.segment(big)[0]
    assert ff[:6] == bytes([0x10, 0x00]) + (5000).to_bytes(4, "big")
    assert isotp.parse_pci(ff)["length"] == 5000
    # CAN FD: SF escape and DLC padding to 12/16/... bytes
    fd = isotp.segment(bytes(20), tx_dl=64)
    assert len(fd) == 1 and fd[0][:2] == b"\x00\x14" and len(fd[0]) == 24
    # STmin encoding (ISO 15765-2 table): 0x7F = 127 ms, 0xF1 = 100 us, reserved -> 127 ms
    assert isotp.stmin_seconds(0x7F) == 0.127 and isotp.stmin_seconds(0xF1) == 0.0001 and isotp.stmin_seconds(0x80) == 0.127
    # extended addressing: first byte is the address extension
    ext = isotp.segment(b"\x3e\x00", ext_addr=0xF1, padding=None)
    assert ext == [b"\xf1\x02\x3e\x00"]
    assert isotp.parse_pci(ext[0], ext_addr=True)["data"] == b"\x3e\x00"
    # normal fixed addressing ids
    assert isotp.normal_fixed_id(0x10, 0xF1) == 0x18DA10F1
    assert isotp.normal_fixed_id(0x33, 0xF1, functional=True) == 0x18DB33F1
    with pytest.raises(isotp.IsoTpError, match="sequence"):
        r = isotp.Reassembler()
        r.feed(frames[0])
        r.feed(frames[2])


def test_isotp_request_flow_control_both_ways(tb):
    """Long request (we receive FC with BS=2, STmin=5 ms) and long reply (we send FC with BS=3)."""
    reply = bytes(range(60))
    ecu = FakeIsoTpEcu(0x7E0, 0x7E8, lambda req: [b"\x6e" + req[1:3]] if req[0] == 0x2E else [reply], bs=2, stmin=5)
    with Node("itp1", ecu) as node:
        c = tb["open_can"]("virtual", "itp1")["connection"]
        req = b"\x2e\xf1\x90" + b"1D4GP00R55B123456ABCDEFG"  # 27 bytes: FF + 3 CFs, BS=2 -> 2 FCs
        r = tb["isotp_request"](c, 0x7E0, req.hex(), padding=0x55)
        assert r["reply"] == "6e f1 90"
        assert ecu.requests[-1] == req
        # STmin honoured between consecutive frames of one block
        cfs = [t for t, cid, d in node.log if cid == 0x7E0 and d[0] >> 4 == 2]
        assert len(cfs) == 3
        assert cfs[1] - cfs[0] >= 0.004
        # padding byte used by the sender
        sf = [d for t, cid, d in node.log if cid == 0x7E0 and d[0] >> 4 == 1][0]
        assert len(sf) == 8
        r = tb["isotp_request"](c, 0x7E0, "22 01 02", block_size=3)
        assert bytes.fromhex(r["reply"]) == reply
        assert ecu.fc_received == 3  # 8 CFs with BS=3 -> FC after FF, after CF3, after CF6
        assert tb["isotp_decode_frame"]("30 02 05")["flow_status_name"] == "continue to send"
    with pytest.raises(ToolFailure, match="no reply"):
        tb["isotp_request"](c, 0x7E3, "3e 00", timeout=0.2)


# ===================================================================== OBD-II


def _obd_engine(req: bytes):
    # Wikipedia "OBD-II PIDs" examples for 01 00 and 01 0C; other values chosen for easy checks.
    table = {
        "0100": "41 00 BE 1F A8 13",
        "0120": "41 20 00 02 00 01",
        "0140": "41 40 40 00 00 00",
        "010c": "41 0C 1A F8",
        "010d": "41 0D 32",
        "0105": "41 05 7B",
        "0101": "41 01 82 07 65 04",
        "012f": "41 2F 80",
        "0142": "41 42 31 2D",
        "03": "43 02 01 33 D0 16",
        "07": "47 00",
        "04": "44",
        "0904": "49 04 01 4A 4D 42 2A 33 36 37 36 31 35 30 30 00 00 00 00",
    }
    if req.hex() == "0902":
        return [VIN_RESPONSE]
    r = table.get(req.hex())
    return [bytes.fromhex(r.replace(" ", ""))] if r else []


def _obd_trans(req: bytes):
    table = {"0100": "41 00 80 00 00 00", "0101": "41 01 00 07 00 00", "03": "43 00", "07": "47 00", "04": "44"}
    r = table.get(req.hex())
    return [bytes.fromhex(r.replace(" ", ""))] if r else []


def test_obd2_offline_decoding():
    assert obd2.decode_pid(0x0C, bytes.fromhex("1AF8"))["value"] == 1726.0  # Wikipedia example
    assert obd2.decode_pid(0x05, b"\x7b")["value"] == 83
    assert obd2.decode_pid(0x10, bytes.fromhex("0190"))["value"] == 4.0
    assert obd2.decode_pid(0x06, b"\x80")["value"] == 0.0
    assert obd2.decode_pid(0x42, bytes.fromhex("312D"))["value"] == 12.589
    st = obd2.decode_pid(0x01, bytes.fromhex("82076504"))["value"]
    assert st["mil_on"] and st["dtc_count"] == 2 and st["ignition"] == "spark"
    assert obd2.supported_from_bitmap(0, bytes.fromhex("BE1FA813"))[:6] == [1, 3, 4, 5, 6, 7]
    assert obd2.decode_dtc(b"\x01\x33") == "P0133" and obd2.decode_dtc(b"\xd0\x16") == "U1016" and obd2.decode_dtc(b"\x41\x23") == "C0123"
    assert obd2.encode_dtc("B1234") == b"\x92\x34"
    assert obd2.parse_dtc_response(bytes.fromhex("430201 33D016".replace(" ", ""))) == ["P0133", "U1016"]
    assert obd2.parse_dtc_response(bytes.fromhex("43 0133 0000 0000".replace(" ", ""))) == ["P0133"]  # K-line style, no count
    assert obd2.parse_mode09(VIN_RESPONSE)["value"] == "1D4GP00R55B123456"
    multi = obd2.parse_mode01(bytes.fromhex("410C1AF80D32"))
    assert [m["value"] for m in multi] == [1726.0, 50]


def test_obd2_over_virtual_two_ecus(tb):
    eng = FakeIsoTpEcu((0x7DF, 0x7E0), 0x7E8, _obd_engine)
    trans = FakeIsoTpEcu((0x7DF, 0x7E1), 0x7E9, _obd_trans)

    n1 = Node("obd1", eng)
    n2 = Node("obd1", trans)
    with n1, n2:
        c = tb["open_can"]("virtual", "obd1")["connection"]
        d = tb["obd_detect"](c, timeout=0.3)
        assert {e["ecu"] for e in d["11bit"]} == {"0x7E8", "0x7E9"} and d["29bit"] == []
        sp = tb["obd_supported_pids"](c)["ecus"]
        eng_pids = [p["pid"] for p in sp["0x7E8"]]
        assert "0x0C" in eng_pids and "0x2F" in eng_pids and "0x42" in eng_pids
        assert [p["pid"] for p in sp["0x7E9"]] == ["0x01"]
        r = tb["obd_read"](c, [0x0C, 0x0D, 0x05, 0x01])["ecus"]
        assert r["0x7E8"]["0x0C"]["value"] == 1726.0 and r["0x7E8"]["0x0C"]["unit"] == "rpm"
        assert r["0x7E8"]["0x0D"]["value"] == 50 and r["0x7E8"]["0x05"]["value"] == 83
        assert r["0x7E8"]["0x01"]["value"]["mil_on"] is True and r["0x7E9"]["0x01"]["value"]["mil_on"] is False
        dt = tb["obd_read_dtcs"](c)["ecus"]
        assert dt["0x7E8"]["dtcs"] == ["P0133", "U1016"] and dt["0x7E9"]["dtcs"] == []
        vi = tb["obd_vehicle_info"](c)["ecus"]["0x7E8"]
        assert vi["VIN"] == "1D4GP00R55B123456"
        assert vi["calibration id (CALID)"] == ["JMB*36761500"]
        # physical request to the engine only (0x7E0)
        r = tb["obd_read"](c, [0x0C], ecu=0)["ecus"]
        assert list(r) == ["0x7E8"]
        with pytest.raises(ToolFailure, match="confirm=true"):
            tb["obd_clear_dtcs"](c)
        cl = tb["obd_clear_dtcs"](c, confirm=True)["result"]
        assert cl == {"0x7E8": "cleared", "0x7E9": "cleared"}
        assert tb["obd_decode"](0x0D, "64")["value"] == 100


def test_obd2_29bit(tb):
    eng = FakeIsoTpEcu((0x18DB33F1, 0x18DA10F1), 0x18DAF110, _obd_engine, ext=True)
    with Node("obd29", eng):
        c = tb["open_can"]("virtual", "obd29")["connection"]
        d = tb["obd_detect"](c, timeout=0.3)
        assert d["11bit"] == [] and d["29bit"][0]["ecu"] == "0x18DAF110"
        vi = tb["obd_vehicle_info"](c, addressing="29bit")["ecus"]["0x18DAF110"]
        assert vi["VIN"] == "1D4GP00R55B123456"
        r = tb["obd_read"](c, [0x0C], addressing="29bit", ecu=0x10)["ecus"]
        assert r["0x18DAF110"]["0x0C"]["value"] == 1726.0
    c2 = tb["open_can"]("virtual", "obd29-empty")["connection"]
    with pytest.raises(ToolFailure, match="no OBD-II reply"):
        tb["obd_read"](c2, [0x0C])


# ===================================================================== UDS


def _uds_ecu():
    state = {"pending_once": True, "session": 1}

    def respond(req: bytes):
        sid = req[0]
        if sid == 0x10:
            state["session"] = req[1]
            return [bytes([0x50, req[1], 0x00, 0x32, 0x01, 0xF4])]  # P2 50 ms, P2* 500*10 ms
        if sid == 0x22:
            did = int.from_bytes(req[1:3], "big")
            if did == 0xF190:
                return [b"\x62\xf1\x90" + b"WVWZZZ1JZXW000001"]
            if did == 0xF18C:
                if state["pending_once"]:
                    state["pending_once"] = False
                    return [b"\x7f\x22\x78", b"\x62\xf1\x8cSN12345"]
                return [b"\x62\xf1\x8cSN12345"]
            return [bytes([0x7F, 0x22, 0x31])]
        if sid == 0x19 and req[1] == 0x02:
            # two DTCs: P0133-00 confirmed+testFailed (0x09), U0100-87 pending (0x04)
            return [bytes([0x59, 0x02, 0xFF, 0x01, 0x33, 0x00, 0x09, 0xC1, 0x00, 0x87, 0x04])]
        if sid == 0x14:
            return [b"\x54"]
        if sid == 0x3E:
            return [] if req[1] & 0x80 else [b"\x7e\x00"]
        if sid == 0x27:
            if req[1] == 1:
                return [b"\x67\x01\x12\x34\x56\x78"]
            return [b"\x67\x02"] if req[2:] == b"\xed\xcb\xa9\x87" else [b"\x7f\x27\x35"]
        if sid == 0x11:
            return [bytes([0x51, req[1]])]
        return [bytes([0x7F, sid, 0x11])]

    return respond


def test_uds_over_virtual(tb):
    ecu = FakeIsoTpEcu(0x7E0, 0x7E8, _uds_ecu())
    with Node("uds1", ecu):
        c = tb["open_can"]("virtual", "uds1")["connection"]
        s = tb["uds_session"](c, 3)
        assert s["p2_server_max_ms"] == 50 and s["p2_star_server_max_ms"] == 5000 and s["name"] == "extended diagnostic"
        d = tb["uds_read_did"](c, [0xF190, 0xF18C, 0x1234])["dids"]
        assert d["0xF190"]["value"] == "WVWZZZ1JZXW000001"
        assert d["0xF18C"]["value"] == "SN12345"  # after a 0x78 response pending
        assert "requestOutOfRange" in d["0x1234"]["error"]
        dtc = tb["uds_read_dtcs"](c)
        assert [x["text"] for x in dtc["dtcs"]] == ["P0133-00", "U0100-87"]
        assert dtc["dtcs"][0]["status_bits"] == ["testFailed", "confirmedDTC"]
        with pytest.raises(ToolFailure, match="confirm"):
            tb["uds_clear_dtcs"](c)
        assert tb["uds_clear_dtcs"](c, confirm=True)["cleared_group"] == "0xFFFFFF"
        assert tb["uds_tester_present"](c)["raw"] == "7e 00"
        sa = tb["uds_security_access"](c, 1)
        assert sa["seed"] == "12 34 56 78"
        with pytest.raises(ToolFailure, match="invalidKey"):
            tb["uds_security_access"](c, 2, "00 00 00 00")
        assert tb["uds_security_access"](c, 2, "ED CB A9 87")["unlocked"]
        with pytest.raises(ToolFailure, match="confirm"):
            tb["uds_ecu_reset"](c, 1)
        assert tb["uds_ecu_reset"](c, 1, confirm=True)["name"] == "hard reset"
        raw = tb["uds_request"](c, "31 01 FF 00")
        assert raw["negative"]["name"] == "serviceNotSupported"
    assert uds.decode_status(0x2C) == ["pendingDTC", "confirmedDTC", "testFailedSinceLastClear"]


# ===================================================================== J1939


def test_j1939_offline_decoding():
    # CSS Electronics "J1939 explained": EEC1 frame 0CF00400 FF FF FF 68 13 FF FF FF -> 621 rpm.
    info = j1939.parse_id(0x0CF00400)
    assert info["pgn"] == 61444 and info["source"] == 0 and info["priority"] == 3
    spns = {s["spn"]: s for s in j1939.decode_spns(61444, bytes.fromhex("FFFFFF6813FFFFFF"))}
    assert spns[190]["value"] == 621.0 and spns[190]["unit"] == "rpm"
    assert spns[512]["value"] is None and spns[512]["status"] == "not available"
    # CCVS 18FEF100: speed bytes 2-3, 1/256 km/h: 0x5000 = 80 km/h
    sp = {s["spn"]: s for s in j1939.decode_spns(65265, bytes.fromhex("FF0050FFFFFFFFFF"))}
    assert sp[84]["value"] == 80.0
    # ET1 coolant 0x7D = 125 - 40 = 85 degC; VEP1 battery 0x0118 * 0.05 = 14.0 V
    assert j1939.decode_spns(65262, bytes.fromhex("7DFFFFFFFFFFFFFF"))[0]["value"] == 85
    assert {s["spn"]: s for s in j1939.decode_spns(65271, bytes.fromhex("FFFFFFFF1801FFFF"))}[168]["value"] == 14.0
    # request PGN in a PDU1 id with destination
    assert j1939.make_id(59904, 0xF9, 0x00, 6) == 0x18EA00F9
    rq = j1939.parse_id(0x18EA00F9)
    assert rq["pgn"] == 59904 and rq["destination"] == 0 and rq["source"] == 0xF9
    # DM1 "no active DTCs" single frame (J1939-73), and one with two DTCs
    assert j1939.decode_dm1(bytes.fromhex("00FF00000000FFFF"))["dtcs"] == []
    dm = j1939.decode_dm1(j1939.encode_dm1([(100, 1, 3), (520192, 31, 1)], lamps=0x04))
    assert dm["lamps"]["amber_warning"] == "on" and dm["lamps"]["malfunction_indicator"] == "off"
    assert [(d["spn"], d["fmi"], d["occurrence_count"]) for d in dm["dtcs"]] == [(100, 1, 3), (520192, 31, 1)]
    assert dm["dtcs"][0]["spn_name"] == "engine oil pressure"
    # NAME round trip
    n = j1939.encode_name(12345, 0x123, function=0, industry_group=1, ecu_instance=1, function_instance=2, vehicle_system=3, arbitrary_address_capable=True)
    d = j1939.decode_name(n.to_bytes(8, "little"))
    assert d["identity_number"] == 12345 and d["manufacturer_code"] == 0x123 and d["function_name"] == "engine"
    assert d["industry_group_name"] == "on-highway equipment" and d["arbitrary_address_capable"] and d["function_instance"] == 2


def _engine_node():
    """Fake J1939 engine ECU at address 0: EEC1 every tick, DM1 by BAM, address claim on request,
    VIN by RTS/CTS when requested by the tool."""
    name = j1939.encode_name(777, 0x2A, function=0, industry_group=1, arbitrary_address_capable=True)
    vin = b"1FUJGLDR12LM12345*"
    dm1 = j1939.encode_dm1([(100, 1, 3), (110, 0, 1)], lamps=0x04)
    state = {"n": 0}

    def tick(node):
        node.send(0x0CF00400, bytes.fromhex("FFFFFF6813FFFFFF"), True)
        node.send(0x18FEEE00, bytes.fromhex("7DFFFFFFFFFFFFFF"), True)
        state["n"] += 1
        if state["n"] % 4 == 1:  # DM1 by BAM (J1939-21)
            packets = (len(dm1) + 6) // 7
            node.send(0x1CECFF00, bytes([32, len(dm1), 0, packets, 0xFF, 0xCA, 0xFE, 0x00]), True)
            for i in range(packets):
                node.send(0x1CEBFF00, bytes([i + 1]) + dm1[i * 7 : i * 7 + 7].ljust(7, b"\xff"), True)

    def handler(node, m):
        if not m.is_extended_id or (m.arbitration_id >> 16) & 0xFF != 0xEA:
            return
        da = (m.arbitration_id >> 8) & 0xFF
        sa = m.arbitration_id & 0xFF
        pgn = int.from_bytes(bytes(m.data[:3]), "little")
        if da not in (0x00, 0xFF):
            return
        if pgn == 60928:
            node.send(0x18EEFF00, name.to_bytes(8, "little"), True)
        elif pgn == 65260 and da == 0x00:
            # RTS/CTS to the requester (J1939-21): RTS, wait CTS, send DTs, wait EndOfMsgAck
            packets = (len(vin) + 6) // 7
            node.send(0x1CEC0000 | sa << 8, bytes([16, len(vin), 0, packets, 0xFF, 0xEC, 0xFE, 0x00]), True)
            seq = 1
            while seq <= packets:
                cts = node.recv(1.0, 0x1CEC0000 | sa)
                assert cts is not None and cts.data[0] == 17, "no CTS"
                for k in range(cts.data[1]):
                    s = cts.data[2] + k
                    node.send(0x1CEB0000 | sa << 8, bytes([s]) + vin[(s - 1) * 7 : s * 7].ljust(7, b"\xff"), True)
                    seq = s + 1
            ack = node.recv(1.0, 0x1CEC0000 | sa)
            assert ack is not None and ack.data[0] == 19
            state["eoma"] = True
        elif pgn == 65253:
            node.send(0x18E80000 | sa << 8, bytes([1, 0xFF, 0xFF, 0xFF, sa, 0xE5, 0xFE, 0x00]), True)  # NACK

    return handler, tick, state


def test_j1939_over_virtual(tb):
    handler, tick, state = _engine_node()
    with Node("j1939a", handler, tick, 0.05):
        c = tb["open_can"]("virtual", "j1939a", 250000)["connection"]
        lst = tb["j1939_listen"](c, 1.0)
        eng = next(n for n in lst["nodes"] if n["source"] == 0)
        eec1 = next(p for p in eng["pgns"] if p["pgn"] == 61444)
        assert any(v["spn"] == 190 and v["value"] == 621.0 for v in eec1["values"])
        assert eec1["rate_hz"] > 5
        assert eng["dm1"]["lamps"]["amber_warning"] == "on"
        assert [(d["spn"], d["fmi"]) for d in eng["dm1"]["dtcs"]] == [(100, 1), (110, 0)]
        claims = tb["j1939_address_claims"](c)["nodes"]
        assert claims[0]["address"] == 0 and claims[0]["identity_number"] == 777 and claims[0]["function_name"] == "engine"
        r = tb["j1939_request"](c, 65260, destination=0)
        assert r["responses"][0]["transport"] == "RTS/CTS"
        assert r["responses"][0]["text"] == "1FUJGLDR12LM12345*"
        time.sleep(0.1)  # the fake ECU records our EndOfMsgAck after we return
        assert state.get("eoma")
        nack = tb["j1939_request"](c, 65253, destination=0)
        assert nack["responses"][0]["ack"] == "NACK"
        dm1 = tb["j1939_read_dm1"](c, source=0, seconds=0.6)
        assert dm1["dm1"]["0"]["active_count"] == 2
        dec = tb["j1939_decode"](0x18FEF100, "FF 00 50 FF FF FF FF FF")
        assert dec["message"]["spns"][2]["value"] == 80.0


# ===================================================================== NMEA 2000


def test_nmea2000_offline_and_fast_packet():
    # 127489 engine dynamic, 26 bytes -> fast packet in 4 frames
    payload = bytes([0]) + struct.pack("<HHHhhIHHB", 4000, 3631, 35815, 1420, 125, 3600 * 1234, 1000, 300, 0xFF) + struct.pack("<HHbb", 0, 0, 55, 40)
    assert len(payload) == 26
    frames = nmea2000.fast_packet_frames(payload, seq=3)
    assert len(frames) == 4 and frames[0][:2] == bytes([0x60, 26]) and frames[1][0] == 0x61
    cid = j1939.make_id(127489, 0x10, priority=2)
    fp = nmea2000.FastPacketReassembler()
    res = [fp.feed(cid, f) for f in frames]
    assert res[:3] == [None, None, None] and res[3][2] == payload
    d = nmea2000.decode(127489, payload)["fields"]
    assert d["oil_pressure_kpa"] == 400.0 and d["oil_temperature_c"] == 89.95 and d["coolant_temperature_c"] == 85.0
    assert d["alternator_v"] == 14.2 and d["engine_hours"] == 1234.0 and d["load_pct"] == 55
    # 129025 position rapid: lat/lon 1e-7 deg
    pos = nmea2000.decode(129025, struct.pack("<ii", int(47.6062 * 1e7), int(-122.3321 * 1e7)))["fields"]
    assert pos == {"latitude": 47.6062, "longitude": -122.3321}
    # 127250 heading 1.5708 rad = 90 deg, magnetic reference
    hd = nmea2000.decode(127250, bytes([1]) + struct.pack("<Hhh", 15708, 0x7FFF, 0x7FFF) + b"\xfd")["fields"]
    assert hd["heading_deg"] == 90.0 and hd["deviation_deg"] is None and hd["reference"] == "magnetic"
    wind = nmea2000.decode(130306, bytes([0]) + struct.pack("<HH", 515, 31416) + b"\xfa\xff\xff")["fields"]
    assert wind["speed_mps"] == 5.15 and wind["angle_deg"] == 180.0 and wind["reference"] == "apparent"
    tmp = nmea2000.decode(130312, bytes([0, 0, 0]) + struct.pack("<HH", 29315, 0xFFFF) + b"\xff")["fields"]
    assert tmp["source"] == "sea" and tmp["actual_c"] == 20.0 and tmp["set_c"] is None
    bat = nmea2000.decode(127508, bytes([1]) + struct.pack("<hhH", 1280, -52, 29815) + b"\x00")["fields"]
    assert bat["voltage_v"] == 12.8 and bat["current_a"] == -5.2 and bat["temperature_c"] == 25.0


def test_nmea2000_listen_over_virtual(tb):
    payload = bytes([0]) + struct.pack("<HHHhhIHHB", 4000, 3631, 35815, 1420, 125, 3600, 1000, 300, 0xFF) + struct.pack("<HHbb", 0, 0, 55, 40)
    name = j1939.encode_name(4242, 229, function=145, industry_group=4, vehicle_system=60, arbitrary_address_capable=True)
    state = {"seq": 0}

    def tick(node):
        node.send(j1939.make_id(127250, 0x23, priority=2), bytes([1]) + struct.pack("<Hhh", 15708, 0x7FFF, 0x7FFF) + b"\xfd")
        node.send(j1939.make_id(129025, 0x23, priority=2), struct.pack("<ii", int(47.6062 * 1e7), int(-122.3321 * 1e7)))
        state["seq"] = (state["seq"] + 1) & 7
        for f in nmea2000.fast_packet_frames(payload, state["seq"]):
            node.send(j1939.make_id(127489, 0x10, priority=2), f)

    def handler(node, m):
        if (m.arbitration_id >> 16) & 0xFF == 0xEA and int.from_bytes(bytes(m.data[:3]), "little") == 60928:
            node.send(j1939.make_id(60928, 0x23, 0xFF), name.to_bytes(8, "little"))

    with Node("n2k1", handler, tick, 0.05):
        c = tb["open_can"]("virtual", "n2k1", 250000)["connection"]
        r = tb["n2k_listen"](c, 0.8)
        devs = {d["source"]: d for d in r["devices"]}
        gps = {p["pgn"]: p for p in devs[0x23]["pgns"]}
        assert gps[127250]["latest"]["heading_deg"] == 90.0
        assert gps[129025]["latest"]["latitude"] == 47.6062
        eng = {p["pgn"]: p for p in devs[0x10]["pgns"]}
        assert eng[127489]["latest"]["coolant_temperature_c"] == 85.0 and eng[127489]["count"] >= 5
        claims = tb["n2k_request"](c, 60928)["responses"]
        assert claims[0]["fields"]["manufacturer"] == "Garmin" and claims[0]["fields"]["device_class"] == 60


# ===================================================================== DeviceNet


def _devicenet_slave(mac: int, product: bytes = b"PowerFlex 40"):
    """Fake Group 2 only DeviceNet slave (independent implementation of allocate, explicit and
    fragmentation). Identity values loosely modelled on an AC drive; not real product data."""
    st = {"owner": None, "store": {(0x64, 1, 1): b"\x00\x00"}, "acks": 0}
    attrs = {1: struct.pack("<H", 1), 2: struct.pack("<H", 2), 3: struct.pack("<H", 0x2D), 4: bytes([3, 2]), 5: struct.pack("<H", 0x0060), 6: struct.pack("<I", 0x00C0FFEE), 7: bytes([len(product)]) + product}
    rsp_id = 0x400 | mac << 3 | 3

    def reply(node, master, body: bytes):
        if len(body) <= 7:
            node.send(rsp_id, bytes([master]) + body, False)
            return
        chunks = [body[i : i + 6] for i in range(0, len(body), 6)]
        for n, ch in enumerate(chunks):
            t = 0 if n == 0 else (2 if n == len(chunks) - 1 else 1)
            node.send(rsp_id, bytes([0x80 | master, t << 6 | n]) + ch, False)
            ack = node.recv(1.0, 0x400 | mac << 3 | 4)
            assert ack is not None and ack.data[1] >> 6 == 3 and ack.data[1] & 0x3F == n
            st["acks"] += 1

    def handler(node, m):
        cid, d = m.arbitration_id, bytes(m.data)
        if cid == (0x400 | mac << 3 | 7) and len(d) == 7 and not d[0] & 0x80:
            node.send(cid, bytes([0x80]) + struct.pack("<HI", 1, 0x00C0FFEE), False)
        elif cid == (0x400 | mac << 3 | 6):
            master, svc = d[0] & 0x3F, d[1]
            if svc == 0x4B:
                if st["owner"] not in (None, d[5]):
                    node.send(rsp_id, bytes([master, 0x94, 0x0C, 0x01]), False)
                    return
                st["owner"] = d[5]
                node.send(rsp_id, bytes([master, 0xCB, 0x00]), False)
            elif svc == 0x4C:
                st["owner"] = None
                node.send(rsp_id, bytes([master, 0xCC]), False)
        elif cid == (0x400 | mac << 3 | 4) and st["owner"] is not None:
            master = d[0] & 0x3F
            if d[0] & 0x80:
                return  # (requests are short in these tests)
            svc, cls, inst = d[1], d[2], d[3]
            if svc == 0x0E:
                if cls == 1 and inst == 1 and d[4] in attrs:
                    reply(node, master, bytes([0x8E]) + attrs[d[4]])
                elif (cls, inst, d[4]) in st["store"]:
                    reply(node, master, bytes([0x8E]) + st["store"][(cls, inst, d[4])])
                else:
                    reply(node, master, bytes([0x94, 0x14, 0xFF]))
            elif svc == 0x10:
                if (cls, inst, d[4]) in st["store"]:
                    st["store"][(cls, inst, d[4])] = d[5:]
                    reply(node, master, bytes([0x90]))
                else:
                    reply(node, master, bytes([0x94, 0x0E, 0xFF]))

    return handler, st


def test_devicenet_ids_offline():
    assert devicenet.decode_id(0x42E) == {"group": 2, "message_id": 6, "mac_id": 5, "mac_role": "destination", "meaning": devicenet.GROUP2_MSG[6]}
    assert devicenet.decode_id(0x3C5)["group"] == 1 and devicenet.decode_id(0x3C5)["message_id"] == 0xF and devicenet.decode_id(0x3C5)["mac_id"] == 5
    assert devicenet.decode_id(0x745)["group"] == 3 and devicenet.decode_id(0x745)["message_id"] == 5
    assert devicenet.decode_id(0x7EF)["group"] == 4
    assert devicenet.decode_id(0x7F5)["group"] is None
    dm = devicenet.describe_frame(0x42F, bytes([0x00]) + struct.pack("<HI", 1, 1234))
    assert dm["duplicate_mac_check"]["vendor"].startswith("Rockwell")


def test_devicenet_over_virtual(tb):
    handler, st = _devicenet_slave(5)
    with Node("dnet1", handler):
        c = tb["open_can"]("virtual", "dnet1", 125000)["connection"]
        nodes = tb["devicenet_scan"](c, first=3, last=7, master_mac=0, timeout=0.1)["nodes"]
        assert len(nodes) == 1 and nodes[0]["mac"] == 5
        n = nodes[0]
        assert n["vendor_id"] == 1 and n["device_type_name"] == "AC drive" and n["product_code"] == 0x2D
        assert n["revision"] == "3.002" and n["serial_number"] == "0x00C0FFEE"
        assert n["product_name"] == "PowerFlex 40"  # 14-byte reply: fragmented, acknowledged per fragment
        assert st["acks"] == 3 and st["owner"] is None  # released after the scan
        g = tb["devicenet_get_attribute"](c, 5, 1, 1, 1)
        assert g["uint_le"] == 1
        tb["devicenet_set_attribute"](c, 5, 0x64, 1, 1, "E8 03")
        assert tb["devicenet_get_attribute"](c, 5, 0x64, 1, 1)["uint_le"] == 1000
        with pytest.raises(ToolFailure, match="attribute not settable"):
            tb["devicenet_set_attribute"](c, 5, 1, 1, 9, "00")
        chk = tb["devicenet_check_mac"](c, 5, timeout=0.3)
        assert chk["in_use"] and chk["answers"][0]["serial_number"] == "0x00C0FFEE"
        assert not tb["devicenet_check_mac"](c, 9, timeout=0.2)["in_use"]
        st["owner"] = 40  # another master owns the node
        with pytest.raises(ToolFailure, match="object state conflict"):
            tb["devicenet_identity"](c, 5)


# ===================================================================== CANopen extras


def _sdo_node(node_id: int, od: dict[tuple[int, int], tuple[int, int]]):
    """Expedited-only SDO server. od maps (index, sub) -> (value, size)."""

    def handler(node, m):
        if m.arbitration_id != 0x600 + node_id:
            return
        d = bytes(m.data)
        idx, sub = d[1] | d[2] << 8, d[3]
        if d[0] == 0x40:
            if (idx, sub) in od:
                v, n = od[(idx, sub)]
                node.send(0x580 + node_id, bytes([0x43 | (4 - n) << 2, d[1], d[2], sub]) + v.to_bytes(4, "little"), False)
            else:
                node.send(0x580 + node_id, bytes([0x80, d[1], d[2], sub]) + (0x06020000).to_bytes(4, "little"), False)

    return handler


EDS_TEXT = """[FileInfo]
FileName=testdrive.eds
[DeviceInfo]
VendorName=Example Motion
VendorNumber=0x000000AB
ProductName=Test Drive
ProductNumber=0x00001234
[6041]
ParameterName=Statusword
ObjectType=0x7
DataType=0x0006
AccessType=ro
PDOMapping=1
[6064]
ParameterName=Position actual value
ObjectType=0x7
DataType=0x0004
AccessType=ro
PDOMapping=1
[1018]
ParameterName=Identity Object
ObjectType=0x9
SubNumber=2
[1018sub1]
ParameterName=Vendor-ID
DataType=0x0007
AccessType=ro
DefaultValue=0x000000AB
"""


def test_canopen_pdo_map_and_eds(tb, tmp_path):
    od = {
        (0x1000, 0): (0x00020192, 4),
        (0x1800, 1): (0x40000183, 4),
        (0x1800, 2): (0xFE, 1),
        (0x1800, 3): (100, 2),
        (0x1800, 5): (50, 2),
        (0x1A00, 0): (2, 1),
        (0x1A00, 1): (0x60410010, 4),
        (0x1A00, 2): (0x60640020, 4),
        (0x1801, 1): (0xC0000283, 4),
        (0x1801, 2): (1, 1),
        (0x1A01, 0): (0, 1),
    }

    def tick(node):
        node.send(0x183, bytes.fromhex("3706E8030000"), False)

    eds = tmp_path / "drive.eds"
    eds.write_text(EDS_TEXT, encoding="utf-8", newline="\n")
    with Node("copdo", _sdo_node(3, od), tick, 0.05):
        c = tb["open_can"]("virtual", "copdo")["connection"]
        r = tb["canopen_pdo_map"](c, 3, "tpdo", [1, 2], str(eds), listen_s=0.5)
        p1, p2 = r["pdos"]
        assert p1["cob_id"] == "0x183" and p1["valid"] and not p1["rtr_allowed"]
        assert p1["transmission_type"].startswith("254") and p1["inhibit_time_ms"] == 10.0 and p1["event_timer_ms"] == 50
        assert [(e["index"], e["bits"], e["byte_offset"]) for e in p1["mapped"]] == [("0x6041", 16, 0), ("0x6064", 32, 2)]
        assert p1["mapped"][0]["name"] == "Statusword"
        assert [v["value"] for v in p1["sample"]["values"]] == [0x0637, 1000]
        assert p2["valid"] is False and p2["mapped"] == [] and p2["transmission_type"].startswith("1: synchronous")
        assert r["eds_device"]["ProductName"] == "Test Drive"
    e = tb["canopen_pdo_eds"](str(eds), mappable_only=True)
    assert set(e["objects"]) == {"0x6041", "0x6064"} and e["objects"]["0x6041"]["data_type"] == "UNSIGNED16"
    e = tb["canopen_pdo_eds"](str(eds), index=0x1018)
    assert e["objects"]["0x1018sub1"]["default"] == "0x000000AB"


def _lss_slave(identity: tuple[int, int, int, int]):
    """Fake LSS slave (CiA 305): switch state, identify, fastscan, inquire, configure, store."""
    st = {"config": False, "node_id": 0xFF, "pending": None, "pos": 0, "sel": {}, "ident": {}, "stored": False}

    def answer(node, data: bytes):
        node.send(0x7E4, data.ljust(8, b"\x00"), False)

    def handler(node, m):
        if m.arbitration_id != 0x7E5:
            return
        d = bytes(m.data)
        cs = d[0]
        val = int.from_bytes(d[1:5], "little")
        if cs == 0x04:
            st["config"] = d[1] == 1
        elif 0x40 <= cs <= 0x43:
            st["sel"][cs - 0x40] = val
            if cs == 0x43 and tuple(st["sel"].get(i) for i in range(4)) == identity:
                st["config"] = True
                answer(node, b"\x44")
        elif 0x46 <= cs <= 0x4B:
            st["ident"][cs - 0x46] = val
            if cs == 0x4B:
                v = st["ident"]
                if v[0] == identity[0] and v[1] == identity[1] and v[2] <= identity[2] <= v[3] and v[4] <= identity[3] <= v[5]:
                    answer(node, b"\x4f")
        elif cs == 0x4C and st["node_id"] == 0xFF and not st["config"]:
            answer(node, b"\x50")
        elif cs == 0x51 and st["node_id"] == 0xFF and not st["config"]:
            bit, sub, nxt = d[5], d[6], d[7]
            if bit == 0x80:
                st["pos"] = 0
                answer(node, b"\x4f")
            elif st["pos"] == sub and (identity[sub] ^ val) >> bit == 0:
                answer(node, b"\x4f")
                if bit == 0:
                    if sub == 3:
                        st["config"] = True
                    st["pos"] = nxt
        elif st["config"] and 0x5A <= cs <= 0x5D:
            answer(node, bytes([cs]) + identity[cs - 0x5A].to_bytes(4, "little"))
        elif st["config"] and cs == 0x5E:
            answer(node, bytes([0x5E, st["node_id"]]))
        elif st["config"] and cs == 0x11:
            ok = 1 <= d[1] <= 127 or d[1] == 0xFF
            if ok:
                st["pending"] = d[1]
            answer(node, bytes([0x11, 0 if ok else 1, 0]))
        elif st["config"] and cs == 0x17:
            st["stored"] = True
            answer(node, b"\x17\x00\x00")

    return handler, st


def test_canopen_lss_over_virtual(tb):
    ident = (0x000000AB, 0x00001234, 0x00010002, 0x0BADBEEF)
    handler, st = _lss_slave(ident)
    with Node("lss1", handler):
        c = tb["open_can"]("virtual", "lss1", 250000)["connection"]
        f = tb["canopen_lss_fastscan"](c, timeout=0.03)
        assert f["found"] and (f["vendor_id"], f["product_code"], f["revision"], f["serial"]) == ("0x000000AB", "0x00001234", "0x00010002", "0x0BADBEEF")
        assert st["config"]
        tb["can_send"](c, 0x7E5, "04 00 00 00 00 00 00 00")  # switch state global: waiting
        time.sleep(0.05)
        idf = tb["canopen_lss_identify"](c, 0xAB, 0x1234)
        assert idf == {"match": True, "non_configured_present": True}
        assert tb["canopen_lss_identify"](c, 0xAC, 0x1234)["match"] is False
        inq = tb["canopen_lss_inquire"](c, *ident)
        assert inq["serial"] == "0x0BADBEEF" and inq["node_id"] == 0xFF
        time.sleep(0.1)  # the fake processes the final switch-to-waiting after we return
        assert st["config"] is False  # back to waiting
        with pytest.raises(ToolFailure, match="confirm"):
            tb["canopen_lss_set_node_id"](c, 5, *ident)
        r = tb["canopen_lss_set_node_id"](c, 5, *ident, confirm=True)
        assert r["configure_node_id"] == "ok" and r["store"] == "ok" and st["pending"] == 5 and st["stored"]


# ===================================================================== ELM327 (fake over TCP)


class FakeElm(threading.Thread):
    """ELM327 emulation on a local TCP port, reached with open_serial("socket://127.0.0.1:<port>").
    Reply text follows the ELM327 data sheet (CR line ends, '>' prompt, headers shown with ATH1)."""

    REPLIES = {
        "ATZ": "\r\rELM327 v1.5\r\r>",
        "ATRV": "12.6V\r\r>",
        "ATDPN": "A6\r\r>",
        "0100": "SEARCHING...\r7E8 06 41 00 BE 1F A8 13 \r7E9 06 41 00 80 00 00 00 \r\r>",
        "010C": "7E8 04 41 0C 1A F8 \r\r>",
        "0902": "7E8 10 14 49 02 01 31 44 34 \r7E8 21 47 50 30 30 52 35 35 \r7E8 22 42 31 32 33 34 35 36 \r\r>",
        "03": "7E8 06 43 02 01 33 D0 16 \r7E9 02 43 00 \r\r>",
        "07": "7E8 02 47 00 \r\r>",
        "0A": "NO DATA\r\r>",
    }

    def __init__(self):
        super().__init__(daemon=True)
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.port = self.srv.getsockname()[1]
        self.echo = True
        self.commands: list[str] = []

    def run(self):
        try:
            s, _ = self.srv.accept()
        except OSError:
            return
        buf = b""
        with s:
            while True:
                try:
                    chunk = s.recv(256)
                except OSError:
                    return
                if not chunk:
                    return
                buf += chunk
                while b"\r" in buf:
                    line, buf = buf.split(b"\r", 1)
                    cmd = line.decode().strip().upper().replace(" ", "")
                    if not cmd:
                        continue
                    self.commands.append(cmd)
                    out = (cmd + "\r") if self.echo else ""
                    if cmd == "ATE0":
                        self.echo = False
                        out = cmd + "\rOK\r\r>"
                    elif cmd in self.REPLIES:
                        out += self.REPLIES[cmd]
                    elif cmd.startswith("AT"):
                        out += "OK\r\r>"
                    else:
                        out += "?\r\r>"
                    s.sendall(out.encode())


def test_elm327_over_fake_tcp(tb):
    elm = FakeElm()
    elm.start()
    try:
        c = tb["open_serial"](f"socket://127.0.0.1:{elm.port}", 38400)["connection"]
        i = tb["elm327_init"](c)
        assert i["version"] == "ELM327 v1.5" and i["battery_voltage"] == "12.6V"
        r = tb["elm327_obd"](c, "0100")
        assert r["protocol"].startswith("ISO 15765-4 CAN (11 bit ID, 500")
        assert {x["ecu"] for x in r["responses"]} == {"0x7E8", "0x7E9"}
        r = tb["elm327_obd"](c, "010C")
        assert r["responses"][0]["values"][0]["value"] == 1726.0
        r = tb["elm327_obd"](c, "0902")
        assert r["responses"][0]["info"]["value"] == "1D4GP00R55B123456"
        d = tb["elm327_read_dtcs"](c)
        assert d["stored"]["responses"][0]["dtcs"] == ["P0133", "U1016"] and d["stored"]["responses"][1]["dtcs"] == []
        assert "NO DATA" in d["permanent"]["error"]
        with pytest.raises(ToolFailure, match="mode 04"):
            tb["elm327_obd"](c, "04")
        assert tb["elm327_command"](c, "ATI")["lines"] == ["OK"]
    finally:
        elm.srv.close()
    lines = ["7E8 10 14 49 02 01 31 44 34", "7E8 21 47 50 30 30 52 35 35", "7E8 22 42 31 32 33 34 35 36"]
    msgs = elm327.assemble(elm327.parse_frames(lines, "6"), "6")
    assert msgs[0]["payload"] == VIN_RESPONSE
    k = elm327.parse_frames(["48 6B 10 41 0C 1A F8 C3"], "3")  # ISO 9141-2: 3 header bytes + checksum
    assert k == [("0x10", bytes.fromhex("410C1AF8"))]


# ===================================================================== recogniser


def test_describe_frame():
    d = recognize_can.describe_frame(0x7DF, False, bytes.fromhex("02010C5555555555"))
    assert d["protocol"] == "OBD-II" and d["details"]["pid"] == "0x0C" and d["confidence"] == "high"
    d = recognize_can.describe_frame(0x7E8, False, bytes.fromhex("04410C1AF8AAAAAA"))
    assert d["protocol"] == "OBD-II" and d["details"]["values"][0]["value"] == 1726.0
    d = recognize_can.describe_frame(0x7E0, False, bytes.fromhex("0322F190CCCCCCCC"))
    assert d["protocol"] == "UDS" and d["details"]["did_name"] == "VIN"
    d = recognize_can.describe_frame(0x7E8, False, bytes.fromhex("037F2278"))
    assert d["protocol"] == "UDS" and "ResponsePending" in d["name"]
    d = recognize_can.describe_frame(0x7E8, False, bytes.fromhex("2147503030523535"))
    assert d["protocol"] == "ISO-TP" and "consecutive" in d["name"]
    d = recognize_can.describe_frame(0x18DAF110, True, bytes.fromhex("0662F19057565700"))
    assert d["protocol"] == "UDS"
    d = recognize_can.describe_frame(0x0CF00400, True, bytes.fromhex("FFFFFF6813FFFFFF"))
    assert d["protocol"] == "J1939" and d["details"]["decoded"]["spns"][3]["value"] == 621.0
    d = recognize_can.describe_frame(j1939.make_id(129025, 0x23, priority=2), True, struct.pack("<ii", 476062000, -1223321000))
    assert d["protocol"] == "NMEA 2000" and d["details"]["decoded"]["latitude"] == 47.6062
    d = recognize_can.describe_frame(j1939.make_id(127489, 0x10, priority=2), True, bytes([0x60, 26, 0, 0xA0, 0x0F, 0, 0, 0]))
    assert d["protocol"] == "NMEA 2000" and d["details"]["fast_packet"]["total_length"] == 26
    d = recognize_can.describe_frame(0x1CECFF00, True, bytes([32, 10, 0, 2, 0xFF, 0xCA, 0xFE, 0]))
    assert d["protocol"] == "J1939" and d["details"]["tp_control"] == "BAM" and d["details"]["transferred_pgn"] == 65226
    d = recognize_can.describe_frame(0x705, False, b"\x05")
    assert d["protocol"] == "CANopen" and d["details"]["state"] == "operational" and d["confidence"] == "high"
    assert any(a["protocol"] == "DeviceNet" for a in d["alternatives"])
    d = recognize_can.describe_frame(0x42F, False, bytes([0x80]) + struct.pack("<HI", 1, 99))
    assert d["protocol"] == "DeviceNet" and "response" in d["name"]
    d = recognize_can.describe_frame(0x7E5, False, bytes([0x51, 0, 0, 0, 0, 0x80, 0, 0]))
    assert any(a["protocol"] == "CANopen" and "LSS" in a["name"] for a in d["alternatives"])
    assert recognize_can.describe_frame(0x123, False, b"")["protocol"] in ("CANopen", "DeviceNet", "unknown")


def test_toolbox_registers_can_auto_tools(tb):
    for name in ("isotp_request", "obd_read", "uds_read_did", "j1939_listen", "n2k_listen", "devicenet_scan", "canopen_pdo_map", "canopen_lss_fastscan", "elm327_obd", "opcua_read"):
        assert name in tb


def test_can_auto_library_entries():
    from wirepilot.library import Library

    lib = Library.load()
    assert not lib.errors
    for pid in ("iso-tp", "obd2", "uds", "j1939", "nmea2000", "devicenet", "opc-ua", "canopen-lss"):
        p = lib.protocols[pid]
        assert {"name", "summary", "physical", "status", "tools", "troubleshooting"} <= set(p), pid
    for aid in ("obd2-db9-cable", "elm327-obd-adapter", "kvaser-leaf-light-v2", "vector-vn1610"):
        assert lib.adapters[aid]["verified"] is False
    for did in ("generic-obd2-vehicle", "generic-j1939-engine-ecu", "rockwell-powerflex-40-22-comm-d", "marine-nmea2000-network", "generic-opcua-server"):
        assert lib.devices[did]["verified"] is False
    h = lib.hookup("generic-obd2-vehicle")
    adapters = {a["id"] for p in h["plans"] for a in p.get("suggested_adapters", [])}
    assert "elm327-obd-adapter" in adapters and "peak-pcan-usb" in adapters
    # every tool named by these protocol entries exists in the toolbox
    tb = build_toolbox(ConnectionManager())
    for pid in ("iso-tp", "obd2", "uds", "j1939", "nmea2000", "devicenet", "opc-ua", "canopen-lss"):
        for t in lib.protocols[pid]["tools"]:
            assert t in tb, (pid, t)
