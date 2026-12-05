"""IEC 60870-5-104, -101 and -103: frame vectors, ASDU codec, and the clients against
in-process fakes (TCP for 104, a fake serial line for 101/103)."""

from __future__ import annotations

import struct
import time
from datetime import datetime

import pytest

from wirepilot.connection import ConnectionManager
from wirepilot.protocols import iec101, iec104
from wirepilot.tools import ToolFailure, build_toolbox
from test_scada_fakes import Fake101Outstation, FakeIec104Server, StreamTransport, TcpServer, add_connection


@pytest.fixture
def mt():
    m = ConnectionManager()
    yield m, build_toolbox(m)
    m.close_all()


# ----------------------------------------------------------------- 104 vectors


def test_u_frames_vectors():
    # STARTDT act / con, STOPDT act, TESTFR act / con as given in IEC 60870-5-104 clause 5.3
    # and seen in every 104 capture.
    assert iec104.apci_u("STARTDT act").hex(" ") == "68 04 07 00 00 00"
    assert iec104.apci_u("STARTDT con").hex(" ") == "68 04 0b 00 00 00"
    assert iec104.apci_u("STOPDT act").hex(" ") == "68 04 13 00 00 00"
    assert iec104.apci_u("TESTFR act").hex(" ") == "68 04 43 00 00 00"
    assert iec104.apci_u("TESTFR con").hex(" ") == "68 04 83 00 00 00"
    assert iec104.apci_s(5).hex(" ") == "68 04 01 00 0a 00"


def test_general_interrogation_vector():
    # The common C_IC_NA_1 example (station interrogation, CA 1, N(S)=N(R)=0):
    # 68 0E 00 00 00 00 64 01 06 00 01 00 00 00 00 14
    f = iec104.apci_i(0, 0, iec104.interrogation_asdu(1))
    assert f.hex(" ") == "68 0e 00 00 00 00 64 01 06 00 01 00 00 00 00 14"
    p = iec104.parse_apdu(f)
    assert p["format"] == "I" and p["asdu"]["type"] == "C_IC_NA_1" and p["asdu"]["cause"] == "activation"
    assert p["asdu"]["objects"][0]["qoi"] == 20


def test_sequence_numbers_encoding():
    f = iec104.apci_i(12345, 32767, b"\x01\x01\x03\x00\x01\x00\x01\x00\x00\x01")
    p = iec104.parse_apdu(f)
    assert (p["ns"], p["nr"]) == (12345, 32767)


def test_asdu_types_decode():
    t = iec104.cp56_encode(datetime(2024, 6, 5, 12, 30, 10, 250000))
    assert iec104.cp56_decode(t)["time"] == "2024-06-05T12:30:10.250"
    cases = [
        (1, b"\x81", {"value": True, "quality": ["IV invalid"]}),
        (3, b"\x02", {"value": "on", "quality": []}),
        (5, b"\x7f\x00", {"value": -1, "transient": False, "quality": []}),
        (7, struct.pack("<I", 0xA5) + b"\x00", {"value": "0x000000A5", "quality": []}),
        (9, struct.pack("<h", 16384) + b"\x00", {"value": 0.5, "raw": 16384, "quality": []}),
        (11, struct.pack("<h", -300) + b"\x01", {"value": -300, "quality": ["OV overflow"]}),
        (13, struct.pack("<f", 1.5) + b"\x00", {"value": 1.5, "quality": []}),
        (15, struct.pack("<i", 99) + b"\x25", {"value": 99, "sequence": 5, "quality": ["CY carry"]}),
    ]
    for tid, elem, expect in cases:
        a = iec104.parse_asdu(iec104.build_asdu(tid, 3, 7, [(0x010203, elem)]))
        o = a["objects"][0]
        assert o["ioa"] == 0x010203 and a["common_address"] == 7 and a["cause"] == "spontaneous"
        for k, v in expect.items():
            assert o[k] == v, (tid, k, o)
    for tid, elem in [(30, b"\x01"), (31, b"\x01"), (32, b"\x01\x00"), (33, bytes(5)), (34, bytes(3)), (35, bytes(3)), (36, bytes(5)), (37, bytes(5))]:
        o = iec104.parse_asdu(iec104.build_asdu(tid, 3, 1, [(1, elem + t)]))["objects"][0]
        assert o["time"] == "2024-06-05T12:30:10.250", tid


def test_sq_and_101_sizes_and_negative():
    a = iec104.parse_asdu(iec104.build_asdu(1, 20, 1, [(10, b"\x01"), (11, b"\x00"), (12, b"\x01")], sq=True))
    assert [o["ioa"] for o in a["objects"]] == [10, 11, 12] and a["sq"]
    b = iec104.build_asdu(9, 3, 5, [(300, b"\x00\x40\x00")], cot_size=1, ca_size=1, ioa_size=2)
    assert len(b) == 2 + 1 + 1 + 2 + 3
    assert iec104.parse_asdu(b, 1, 1, 2)["objects"][0]["ioa"] == 300
    n = iec104.parse_asdu(iec104.build_asdu(45, 47, 1, [(5, b"\x81")], negative=True))
    assert n["negative"] and "IOA" in n["hint"] and n["objects"][0]["select"] is True


def test_decode_stream_tool(mt):
    _, tb = mt
    data = iec104.apci_u("STARTDT act") + iec104.apci_i(0, 0, iec104.interrogation_asdu(1)) + iec104.apci_s(3)
    r = tb["iec104_decode"](data.hex())
    assert [a["format"] for a in r["apdus"]] == ["U", "I", "S"]


# ----------------------------------------------------------------- 104 client


def _srv(mt):
    fake = FakeIec104Server(ca=1)
    srv = TcpServer(fake)
    cid = mt[1]["open_tcp"]("127.0.0.1", srv.port)["connection"]
    return fake, srv, cid


def test_iec104_interrogation_and_acks(mt):
    fake, srv, cid = _srv(mt)
    _, tb = mt
    try:
        tb["iec104_start"](cid)
        assert fake.started
        r = tb["iec104_interrogation"](cid)
        assert r["confirmed"] and r["terminated"]
        rows = {p["ioa"]: p for p in r["points"]}
        assert rows[100]["value"] is True and rows[101]["quality"] == ["IV invalid"]
        assert rows[2000]["value"] == 230.5 and rows[2000]["type"] == "M_ME_NC_1"
        assert rows[102]["time"] == "2024-06-05T12:30:10.000"
        assert rows[300]["value"] == "off" and rows[301]["value"] == "on"  # SQ=1 double points
        assert rows[400]["quality"] == ["NT not topical"]
        time.sleep(0.05)
        assert fake.s_frames and fake.s_frames[-1] == 7  # all 7 I-frames acknowledged
        c = tb["iec104_counter_interrogation"](cid)
        assert c["points"][0]["value"] == 123456
        assert tb["iec104_test"](cid)["testfr_con"]
        assert fake.client_nr[-1] == 7  # our N(R) in the second I-frame
        assert tb["iec104_stop"](cid)["stopped"]
    finally:
        srv.close()


def test_iec104_wrong_common_address(mt):
    fake, srv, cid = _srv(mt)
    _, tb = mt
    try:
        tb["iec104_start"](cid, common_address=9)
        with pytest.raises(ToolFailure, match="unknown common address"):
            tb["iec104_interrogation"](cid, timeout=2)
    finally:
        srv.close()


def test_iec104_commands(mt):
    fake, srv, cid = _srv(mt)
    _, tb = mt
    try:
        r = tb["iec104_command"](cid, 5000, True)
        assert [s["phase"] for s in r["steps"]] == ["select", "execute"] and r["terminated"]
        assert [a["objects"][0]["select"] for a in fake.received[-2:]] == [True, False]
        d = tb["iec104_command"](cid, 5001, "off", kind="double", mode="direct")
        assert d["steps"][0]["confirmation"]["objects"][0]["value"] == "off"
        sp = tb["iec104_command"](cid, 5002, 12.5, kind="setpoint_float", mode="direct")
        assert sp["steps"][0]["confirmation"]["objects"][0]["value"] == 12.5
        with pytest.raises(ToolFailure, match="rejected"):
            tb["iec104_command"](cid, 999, True)
        cs = tb["iec104_clock_sync"](cid)
        assert cs["confirmation"]["cot"] == 7
    finally:
        srv.close()


def test_iec104_spontaneous_listen(mt):
    fake, srv, cid = _srv(mt)
    _, tb = mt
    try:
        tb["iec104_start"](cid)
        fake.spontaneous()
        r = tb["iec104_listen"](cid, 0.4)
        assert r["points"][0]["ioa"] == 500 and r["points"][0]["cause"] == "spontaneous"
    finally:
        srv.close()


def test_iec104_needs_tcp(mt):
    _, tb = mt
    c = tb["open_sim"]("echo")["connection"]
    with pytest.raises(ToolFailure, match="TCP"):
        tb["iec104_interrogation"](c)


# ----------------------------------------------------------------- 101 / 103


def test_ft12_frames():
    # Fixed frame "request status of link" to address 1: 10 49 01 4A 16 (checksum 0x49 + 0x01).
    assert iec101.fixed_frame(0x49, 1).hex(" ") == "10 49 01 4a 16"
    v = iec101.variable_frame(0x73, 1, iec104.interrogation_asdu(1, cot_size=1, ca_size=1, ioa_size=2))
    assert v.hex(" ") == "68 09 09 68 73 01 64 01 06 01 00 00 14 f4 16"
    p = iec101.parse_frame(v)
    assert p["function"] == "user data SEND/CONFIRM" and p["fcb"] == 1 and p["asdu"][0] == 100
    assert iec101.parse_frame(b"\xe5")["kind"] == "single_char_ack"
    with pytest.raises(iec101.Iec101Error, match="checksum"):
        iec101.parse_frame(bytes.fromhex("1049014b16"))
    d = iec101.decode_stream(v + b"\xe5" + iec101.fixed_frame(0x0B, 1))
    assert d["frames"][0]["asdu"]["type"] == "C_IC_NA_1" and d["frames"][2]["function"] == "status of link"


def test_iec101_link_init_and_interrogation(mt):
    m, tb = mt
    fake = Fake101Outstation(address=3)
    cid = add_connection(m, "ft12", StreamTransport(fake, baudrate=9600))
    tb["iec101_configure"](cid, link_address=3, common_address_size=1, cot_size=1, ioa_size=2)
    init = tb["iec101_link_init"](cid)
    assert init["status"]["function"] == "status of link" and fake.reset
    assert init["class1_after_reset"][0]["type"] == "M_EI_NA_1"
    r = tb["iec101_interrogation"](cid)
    assert r["confirmed"] and r["terminated"]
    assert {p["ioa"]: p["value"] for p in r["points"]} == {1: True, 2: False, 10: 777}
    # FCB alternates on every FCV frame after the reset
    assert fake.fcbs[0] == 1 and all(a != b for a, b in zip(fake.fcbs, fake.fcbs[1:]))
    poll = tb["iec101_poll"](cid, 2)
    assert poll["replies"][0]["function"] == "NACK (requested data not available)"
    cmd = tb["iec101_command"](cid, 20, True, mode="direct")
    assert cmd["steps"][0]["confirmation"]["cot"] == 7
    assert tb["iec101_clock_sync"](cid)["confirmed"]


def test_iec101_no_reply(mt):
    m, tb = mt
    fake = Fake101Outstation(address=3)
    cid = add_connection(m, "ft12b", StreamTransport(fake))
    tb["iec101_configure"](cid, link_address=4, timeout=0.2)
    with pytest.raises(ToolFailure, match="no reply from link address 4"):
        tb["iec101_link_init"](cid)


def test_iec103_interrogation(mt):
    m, tb = mt
    fake = Fake101Outstation(address=5, profile="103")
    cid = add_connection(m, "ft12c", StreamTransport(fake))
    tb["iec101_configure"](cid, link_address=5, profile="103")
    init = tb["iec101_link_init"](cid)
    ident = init["class1_after_reset"][0]
    assert ident["type"] == "identification" and ident["ascii"] == "RELAY-01"
    r = tb["iec103_interrogation"](cid, scan_number=7)
    assert r["terminated"]
    msg, meas, term = r["asdus"]
    assert msg["type"] == "time-tagged message" and msg["value"] == "on" and msg["fun"] == 160 and msg["inf"] == 16
    assert meas["measurands"][0]["fraction_of_full_scale"] == 0.5 and meas["measurands"][1]["overflow"]
    assert term["scan_number"] == 7
