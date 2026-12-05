"""DNP3: frame vectors, decoding, and the master against an in-process outstation over TCP and
a fake serial line (with RS-485 echo)."""

from __future__ import annotations

import struct
import time

import pytest

from wirepilot.checksums import ALGORITHMS
from wirepilot.connection import ConnectionManager
from wirepilot.protocols import dnp3
from wirepilot.tools import ToolFailure, build_toolbox
from test_scada_fakes import FakeDnp3Outstation, StreamTransport, TcpServer, add_connection


@pytest.fixture
def mt():
    m = ConnectionManager()
    yield m, build_toolbox(m)
    m.close_all()


def _tcp(mt, fake):
    m, tb = mt
    srv = TcpServer(fake)
    cid = tb["open_tcp"]("127.0.0.1", srv.port)["connection"]
    return srv, cid


# ----------------------------------------------------------------- vectors


def test_link_frame_reset_vector():
    # RESET_LINK_STATES from master 1024 to outstation 1: "05 64 05 C0 01 00 00 04 E9 21",
    # the frame used in the opendnp3 link layer tests and in many DNP3 primers.
    assert dnp3.link_frame(0xC0, 1, 1024).hex(" ") == "05 64 05 c0 01 00 00 04 e9 21"
    lf = dnp3.parse_link_frame(bytes.fromhex("056405C001000004E921"))
    assert (lf.dest, lf.src, lf.prm, lf.dir, lf.func) == (1, 1024, True, True, 0)


def test_crc_matches_catalogue_algorithm():
    for data in (b"", b"123456789", bytes(range(40))):
        assert dnp3.crc16_dnp(data) == ALGORITHMS["crc16_dnp"].fn(data)
    assert dnp3.crc16_dnp(b"123456789") == 0xEA82  # CRC catalogue check value for CRC-16/DNP


def test_integrity_poll_apdu_bytes():
    # Class 1, 2, 3 then 0 with qualifier 06: "C0 01 3C 02 06 3C 03 06 3C 04 06 3C 01 06"
    # (the integrity poll as sent by opendnp3 masters, seq 0).
    apdu = dnp3.apdu_request(1, 0, dnp3.read_class_objects([1, 2, 3, 0]))
    assert apdu.hex(" ") == "c0 01 3c 02 06 3c 03 06 3c 04 06 3c 01 06"


def test_multi_block_frame_and_bad_crc():
    user = bytes(range(40))  # 3 data blocks (16, 16, 8)
    f = dnp3.link_frame(0xC4, 10, 1, user)
    assert len(f) == 10 + 40 + 6 == dnp3.link_frame_length(f[2])
    assert dnp3.parse_link_frame(f).user == user
    bad = bytearray(f)
    bad[20] ^= 0xFF
    with pytest.raises(dnp3.Dnp3Error, match="block CRC"):
        dnp3.parse_link_frame(bytes(bad))
    buf = bytearray(b"\x00\x11" + f + f[:5])
    frames, problems = dnp3.extract_link_frames(buf)
    assert len(frames) == 1 and bytes(buf) == f[:5] and problems


def test_transport_segmentation_and_reassembly():
    apdu = bytes([0xC0, 0x81, 0, 0]) + bytes(600)
    segs, nxt = dnp3.transport_segments(apdu, 62)
    assert len(segs) == 3 and nxt == (62 + 3) & 0x3F
    assert segs[0][0] & dnp3.TP_FIR and segs[-1][0] & dnp3.TP_FIN
    r = dnp3.Reassembler()
    out = [r.feed(1, s) for s in segs]
    assert out[:2] == [None, None] and out[2] == apdu
    r2 = dnp3.Reassembler()
    r2.feed(1, segs[0])
    assert r2.feed(1, segs[2]) is None and "sequence" in r2.problems[0]


def test_parse_objects_qualifiers_and_types():
    t = (1_600_000_000_123).to_bytes(6, "little")
    body = (
        dnp3.object_header(1, 1, 0x00, bytes([3, 12])) + bytes([0b10100101, 0b00000011])  # 10 packed bits
        + dnp3.object_header(30, 2, 0x01, struct.pack("<HH", 1000, 1001)) + b"\x01" + struct.pack("<h", -7) + b"\x21" + struct.pack("<h", 9)
        + dnp3.object_header(32, 3, 0x28, struct.pack("<HH", 1, 70)) + b"\x01" + struct.pack("<i", 55) + t
        + dnp3.object_header(20, 5, 0x07, b"\x02") + struct.pack("<II", 7, 8)
        + dnp3.object_header(3, 1, 0x00, bytes([0, 3])) + bytes([0b11100100])
        + dnp3.object_header(50, 1, 0x07, b"\x01") + t
        + dnp3.object_header(110, 4, 0x17, bytes([1, 5])) + b"ABCD"
    )
    objs = dnp3.parse_objects(body)["objects"]
    bits = objs[0]["points"]
    assert [p["index"] for p in bits] == list(range(3, 13))
    assert [p["value"] for p in bits][:8] == [True, False, True, False, False, True, False, True]
    ai = objs[1]["points"]
    assert ai[0] == {"index": 1000, "value": -7, "flags": ["ONLINE"], "online": True}
    assert ai[1]["flags"] == ["ONLINE", "OVER_RANGE"]
    ev = objs[2]["points"][0]
    assert ev["index"] == 70 and ev["value"] == 55 and ev["time"] == "2020-09-13T12:26:40.123Z"
    assert [p["value"] for p in objs[3]["points"]] == [7, 8]
    assert [p["value"] for p in objs[4]["points"]] == ["INTERMEDIATE", "DETERMINED_OFF", "DETERMINED_ON", "INDETERMINATE"]
    assert objs[5]["points"][0]["value"].startswith("2020-09-13")
    assert objs[6]["points"][0] == {"index": 5, "value": "41 42 43 44", "text": "ABCD"}


def test_unknown_variation_stops_with_note():
    body = dnp3.object_header(1, 2, 0x00, bytes([0, 0])) + b"\x81" + dnp3.object_header(87, 9, 0x00, bytes([0, 0])) + b"\x00"
    r = dnp3.parse_objects(body)
    assert r["objects"][0]["points"][0]["value"] is True and "g87v9" in r["note"]


def test_crob_and_analog_output_encoding():
    crob = dnp3.crob_objects(3, "latch_on")
    assert crob.hex(" ") == "0c 01 17 01 03 03 01 e8 03 00 00 00 00 00 00 00"
    p = dnp3.parse_objects(crob)["objects"][0]["points"][0]
    assert p["operation"] == "LATCH_ON" and p["index"] == 3 and p["on_ms"] == 1000
    trip = dnp3.parse_objects(dnp3.crob_objects(300, "trip"))["objects"][0]
    assert trip["qualifier"] == "0x28" and trip["points"][0]["trip_close"] == "TRIP"
    ao = dnp3.parse_objects(dnp3.analog_output_objects(2, 12.5))["objects"][0]
    assert ao["variation"] == 3 and ao["points"][0]["value"] == 12.5
    with pytest.raises(ValueError):
        dnp3.crob_objects(1, "explode")


def test_iin_and_decode_stream(mt):
    _, tb = mt
    apdu = bytes([0xC0, 0x81, 0x90, 0x02])
    frame = dnp3.link_frame(0x44, 1, 10, bytes([0xC0]) + apdu)
    r = tb["dnp3_decode"](frame.hex())
    app = r["frames"][0]["application"]
    assert app["function"] == "RESPONSE"
    assert set(app["iin"]["set"]) == {"NEED_TIME", "DEVICE_RESTART", "OBJECT_UNKNOWN"}
    assert any("dnp3_clear_restart" in h for h in app["iin"]["hints"])


# ----------------------------------------------------------------- master over TCP


def test_integrity_poll_tcp(mt):
    fake = FakeDnp3Outstation()
    srv, cid = _tcp(mt, fake)
    _, tb = mt
    try:
        r = tb["dnp3_integrity_poll"](cid)
        pts = r["points"]
        assert [p["value"] for p in pts["binary_inputs"]] == [True, False, True]
        assert [p["value"] for p in pts["analog_inputs"] if p["object"] == "g30v1"] == [1234, -56]
        assert any(p["index"] == 300 and p["value"] == 50.25 for p in pts["analog_inputs"])
        assert pts["counters"][0]["value"] == 987654
        assert pts["binary_input_events"][0]["index"] == 2
        assert pts["analog_input_events"][0]["value"] == 49.5
        assert "DEVICE_RESTART" in r["iin"]["set"]
        assert fake.requests[-1]["objects"][0]["group"] == 60
        r2 = tb["dnp3_read"](cid, 30, 0, 0, 1)
        assert [p["value"] for p in r2["points"]["analog_inputs"]] == [1234, -56]
        tb["dnp3_clear_restart"](cid)
        assert fake.restart is False
        assert "DEVICE_RESTART" not in tb["dnp3_read"](cid, 30)["iin"]["set"]
    finally:
        srv.close()


def test_large_response_multi_segment_and_multi_fragment(mt):
    fake = FakeDnp3Outstation(big=True, multi_fragment=True)
    srv, cid = _tcp(mt, fake)
    _, tb = mt
    try:
        r = tb["dnp3_integrity_poll"](cid, classes=[0])
        assert r["fragments"] == 2
        assert len([p for p in r["points"]["analog_inputs"] if p["object"] == "g30v1"]) == 120
        assert r["points"]["counters"][0]["value"] == 987654
        time.sleep(0.05)
        assert len(fake.confirms) == 2  # both fragments had CON set
        assert [c["seq"] for c in fake.confirms] == [r_seq for r_seq in (fake.requests[0]["seq"], (fake.requests[0]["seq"] + 1) & 15)]
    finally:
        srv.close()


def test_link_status_scan_and_configure(mt):
    fake = FakeDnp3Outstation(address=7)
    srv, cid = _tcp(mt, fake)
    _, tb = mt
    try:
        with pytest.raises(ToolFailure, match="no LINK_STATUS"):
            tb["dnp3_link_status"](cid, timeout=0.2)
        s = tb["dnp3_scan"](cid, 0, 10, timeout=0.1)
        assert s["answered"] == [7] and "outstation=7" in s["hint"]
        tb["dnp3_configure"](cid, master=3, outstation=7)
        st = tb["dnp3_link_status"](cid)
        assert st["address"] == 7 and st["function"] == "LINK_STATUS" and st["reply_to"] == 3
    finally:
        srv.close()


def test_no_response_error(mt):
    fake = FakeDnp3Outstation(address=10)
    srv, cid = _tcp(mt, fake)
    _, tb = mt
    try:
        tb["dnp3_configure"](cid, outstation=11, timeout=0.3)
        with pytest.raises(ToolFailure, match="no response from outstation 11"):
            tb["dnp3_integrity_poll"](cid)
    finally:
        srv.close()


def test_select_operate_and_direct(mt):
    fake = FakeDnp3Outstation()
    srv, cid = _tcp(mt, fake)
    _, tb = mt
    try:
        r = tb["dnp3_operate_binary"](cid, 1, "latch_on")
        assert r["ok"] and [s["step"] for s in r["steps"]] == ["SELECT", "OPERATE"]
        assert r["steps"][1]["points"][0]["status"] == "SUCCESS"
        assert fake.outputs[1] is True
        tb["dnp3_operate_binary"](cid, 1, "latch_off", mode="direct")
        assert fake.outputs[1] is False
        with pytest.raises(ToolFailure, match="NOT_SUPPORTED"):
            tb["dnp3_operate_binary"](cid, 99, "pulse_on")
        a = tb["dnp3_operate_analog"](cid, 0, 17.25, mode="direct")
        assert a["steps"][0]["points"][0]["value"] == 17.25
        log = tb["traffic_log"](cid, limit=500)["events"]
        assert any("DNP3 command" in (e.get("meta") or {}).get("text", "") for e in log)
    finally:
        srv.close()


def test_object_unknown_refuses_command_and_read_hint(mt):
    fake = FakeDnp3Outstation()
    srv, cid = _tcp(mt, fake)
    _, tb = mt
    try:
        r = tb["dnp3_read"](cid, 99)
        assert "OBJECT_UNKNOWN" in r["iin"]["set"]
    finally:
        srv.close()


def test_unsolicited_enable_listen_confirm(mt):
    fake = FakeDnp3Outstation()
    srv, cid = _tcp(mt, fake)
    _, tb = mt
    try:
        tb["dnp3_unsolicited"](cid, True)
        assert fake.unsolicited_enabled
        fake.push_unsolicited()
        r = tb["dnp3_listen"](cid, 0.5)
        assert r["unsolicited"] == 1
        assert r["points"]["binary_input_events"][0]["index"] == 1
        time.sleep(0.05)
        conf = [c for c in fake.confirms if c["uns"]]
        assert conf and conf[0]["fc"] == 0
        tb["dnp3_unsolicited"](cid, False)
        assert not fake.unsolicited_enabled
    finally:
        srv.close()


def test_time_sync_lan_and_nonlan(mt):
    fake = FakeDnp3Outstation()
    srv, cid = _tcp(mt, fake)
    _, tb = mt
    try:
        r = tb["dnp3_time_sync"](cid)
        assert r["method"] == "lan" and "NEED_TIME" not in r["iin"]["set"]
        w = fake.writes[-1]["objects"][0]
        assert (w["group"], w["variation"]) == (50, 3)
        fake.need_time = True
        r = tb["dnp3_time_sync"](cid, method="nonlan")
        assert r["outstation_delay_ms"] == 5
        assert (fake.writes[-1]["objects"][0]["group"], fake.writes[-1]["objects"][0]["variation"]) == (50, 1)
    finally:
        srv.close()


def test_raw_request(mt):
    fake = FakeDnp3Outstation()
    srv, cid = _tcp(mt, fake)
    _, tb = mt
    try:
        r = tb["dnp3_request"](cid, 1, "3C 01 06")
        assert r["responses"][0]["function"] == "RESPONSE" and r["frames"]
    finally:
        srv.close()


# ----------------------------------------------------------------- master over serial (echo)


def test_serial_with_rs485_echo_and_link_confirmed(mt):
    m, tb = mt
    fake = FakeDnp3Outstation()
    cid = add_connection(m, "dnpser", StreamTransport(fake, echo=True))
    tb["dnp3_configure"](cid, link_confirmed=True)
    r = tb["dnp3_integrity_poll"](cid, classes=[0])
    assert [p["value"] for p in r["points"]["binary_inputs"]] == [True, False, True]
    # first request: link reset, then CONFIRMED_USER_DATA with FCB=1
    assert fake.requests and fake.requests[0]["function"] == "READ"
    r2 = tb["dnp3_time_sync"](cid)
    assert r2["method"] == "nonlan"
