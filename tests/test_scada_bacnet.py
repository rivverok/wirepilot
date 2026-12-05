"""BACnet/IP and MS/TP: tag codec, packet vectors, client against an in-process device on a
127.0.0.1 UDP port, MS/TP frame CRC vectors and trunk analysis."""

from __future__ import annotations

import pytest

from wirepilot.checksums import ALGORITHMS
from wirepilot.connection import ConnectionManager
from wirepilot.protocols import bacnet, mstp
from wirepilot.tools import ToolFailure, build_toolbox
from test_scada_fakes import FakeBacnetDevice, StreamTransport, UdpServer, add_connection, open_loopback_udp


@pytest.fixture
def mt():
    m = ConnectionManager()
    yield m, build_toolbox(m)
    m.close_all()


@pytest.fixture
def dev():
    d = FakeBacnetDevice()
    srv = UdpServer(d.handle)
    yield d, srv
    srv.close()


# ----------------------------------------------------------------- codec


def test_who_is_broadcast_bytes():
    # Who-Is without limits as seen in every BACnet/IP capture: 81 0B 00 08 01 00 10 08
    assert bacnet.bvlc(bacnet.npdu(False) + bacnet.who_is(), broadcast=True).hex(" ") == "81 0b 00 08 01 00 10 08"
    # with range 100..200: context 0 and 1 unsigned
    assert bacnet.who_is(100, 200).hex(" ") == "10 08 09 64 19 c8"


def test_read_property_request_bytes():
    # ReadProperty analog-input 1 present-value, invoke id 1, max APDU 1476:
    # 81 0A 00 11 | 01 04 | 00 05 01 0C | 0C 00 00 00 01 | 19 55
    pkt = bacnet.bvlc(bacnet.npdu(True) + bacnet.confirmed_request(1, 12, bacnet.read_property_body(0, 1, 85)))
    assert pkt.hex(" ") == "81 0a 00 11 01 04 00 05 01 0c 0c 00 00 00 01 19 55"
    d = bacnet.parse_packet(pkt)
    assert d["apdu"]["service"] == "readProperty" and d["apdu"]["object"] == "analog-input:1" and d["apdu"]["property"] == "present-value"


def test_application_tags_roundtrip():
    cases = [
        (None, "null"), (True, "boolean"), (False, "boolean"), (0, "unsigned"), (70000, "unsigned"),
        (-2, "signed"), (-70000, "signed"), (21.5, "real"), (1e100, "double"), ("ab cd", "octet-string"),
        ("Zone 1 temp", "character-string"), ([True, False, True], "bit-string"), (3, "enumerated"),
        ("2024-06-05", "date"), ("12:30:10.05", "time"), ("analog-value:7", "object-identifier"),
    ]
    for v, k in cases:
        enc = bacnet.app_encode(v, k)
        tag, n = bacnet.read_tag(enc, 0)
        assert n == len(enc), k
        out = bacnet.decode_app(tag)
        if k == "object-identifier":
            assert out["id"] == "analog-value:7"
        elif k == "time":
            assert out == "12:30:10.05"
        else:
            assert out == v, (k, out)
    long = bacnet.app_encode("x" * 300, "character-string")
    assert long[:4] == bytes([0x75, 0xFE, 0x01, 0x2D]) and bacnet.decode_app(bacnet.read_tag(long, 0)[0]) == "x" * 300
    # extended tag number (> 14) and context tags
    assert bacnet.ctx_unsigned(20, 5) == bytes([0xF9, 20, 5])
    assert bacnet.opening(3) == b"\x3e" and bacnet.closing(3) == b"\x3f"


def test_names_and_lookup():
    assert bacnet.object_type_id("AI") == 0 and bacnet.object_type_id("binary-output") == 4
    assert bacnet.object_type_id("multi_state_value") == 19 and bacnet.object_type_id(130) == 130
    assert bacnet.property_id("present-value") == 85 and bacnet.property_id("object_list") == 76
    with pytest.raises(ValueError):
        bacnet.object_type_id("flux-capacitor")
    assert bacnet.default_value_type(1, 85, 3) == "real" and bacnet.default_value_type(4, 85, 1) == "enumerated"
    assert bacnet.default_value_type(19, 85, 2) == "unsigned" and bacnet.default_value_type(2, 85, None) == "null"


def test_error_reject_abort_decoding():
    e = bacnet.parse_apdu(bytes([0x50, 7, 12, 0x91, 1, 0x91, 31]))
    assert e["error_class"] == "object" and e["error_code"] == "unknown-object"
    assert bacnet.parse_apdu(bytes([0x60, 7, 9]))["reason"] == "unrecognized-service"
    a = bacnet.parse_apdu(bytes([0x71, 7, 4]))
    assert a["reason"] == "segmentation-not-supported" and a["from_server"]


def test_routed_npdu():
    n = bacnet.npdu(True, dnet=5, dadr=b"\x07")
    assert n.hex(" ") == "01 24 00 05 01 07 ff"
    info, i = bacnet.parse_npdu(n)
    assert info["dnet"] == 5 and info["dadr"] == "07" and info["hop_count"] == 255 and i == len(n)


# ----------------------------------------------------------------- client against a fake device


def test_who_is_unicast_discovery(mt, dev):
    _, tb = mt
    d, srv = dev
    r = tb["bacnet_who_is"](target="127.0.0.1", port=srv.port, local_port=0, bind_ip="127.0.0.1", timeout=0.5)
    assert r["devices"][0]["device_instance"] == 1234 and r["devices"][0]["vendor_id"] == 999
    assert r["devices"][0]["segmentation"] == "no-segmentation"
    r2 = tb["bacnet_who_is"](target="127.0.0.1", port=srv.port, low=1, high=10, local_port=0, bind_ip="127.0.0.1", timeout=0.3)
    assert r2["devices"] == []


def test_read_properties(mt, dev):
    m, tb = mt
    d, srv = dev
    cid = open_loopback_udp(m, srv.port)
    assert tb["bacnet_read_property"](cid, "AI", 1)["value"] == 21.5
    assert tb["bacnet_read_property"](cid, "analog-input", 1, "object-name")["value"] == "Room Temp"
    assert tb["bacnet_read_property"](cid, "AI", 1, "units")["value"] == "degrees-celsius"
    sf = tb["bacnet_read_property"](cid, "AI", 1, "status-flags")["value"]
    assert sf == {"in-alarm": False, "fault": True, "overridden": False, "out-of-service": False}
    assert tb["bacnet_read_property"](cid, "BO", 3)["value"] == "inactive"
    with pytest.raises(ToolFailure, match="unknown-object"):
        tb["bacnet_read_property"](cid, "AI", 77)
    with pytest.raises(ToolFailure, match="unknown-property"):
        tb["bacnet_read_property"](cid, "AV", 2, "units")


def test_device_info_and_object_list(mt, dev):
    m, tb = mt
    d, srv = dev
    cid = open_loopback_udp(m, srv.port)
    info = tb["bacnet_device_info"](cid, 1234)
    assert info["object-name"] == "Boiler Plant" and info["vendor-identifier"] == 999 and info["object_count"] == 4
    assert info["system-status"] == "operational" and info["segmentation-supported"] == "no-segmentation"
    ol = tb["bacnet_object_list"](cid, 1234)
    assert ol["method"] == "whole array" and ol["total"] == 4
    rows = {r["object"]: r for r in ol["objects"]}
    assert rows["analog-input:1"]["name"] == "Room Temp" and rows["analog-input:1"]["units"] == "degrees-celsius"
    assert rows["binary-output:3"]["present_value"] == "inactive"


def test_object_list_falls_back_on_segmentation_abort(mt):
    m, tb = mt
    d = FakeBacnetDevice(segment_abort=True)
    srv = UdpServer(d.handle)
    try:
        cid = open_loopback_udp(m, srv.port)
        ol = tb["bacnet_object_list"](cid, 1234, with_names=False)
        assert ol["method"] == "element by element"
        assert [r["object"] for r in ol["objects"]] == ["device:1234", "analog-input:1", "analog-value:2", "binary-output:3"]
    finally:
        srv.close()


def test_read_multiple(mt, dev):
    m, tb = mt
    d, srv = dev
    cid = open_loopback_udp(m, srv.port)
    r = tb["bacnet_read_multiple"](cid, [{"object_type": "AI", "instance": 1, "properties": ["present-value", "units", "description"]}, {"object_type": "AV", "instance": 2, "properties": ["object-name"]}])
    p0 = r["results"][0]["properties"]
    assert p0["present-value"] == 21.5 and p0["units"] == "degrees-celsius"
    assert p0["description"] == {"error": "property/unknown-property"}
    assert r["results"][1]["properties"]["object-name"] == "Setpoint"


def test_write_property(mt, dev):
    m, tb = mt
    d, srv = dev
    cid = open_loopback_udp(m, srv.port)
    w = tb["bacnet_write_property"](cid, "AV", 2, 22.5, priority=8)
    assert w["value_type"] == "real" and d.writes[-1] == {"object": "analog-value:2", "property": 85, "value": [22.5], "priority": 8}
    tb["bacnet_write_property"](cid, "BO", 3, "active", priority=8)
    assert d.writes[-1]["value"] == [1]
    tb["bacnet_write_property"](cid, "AV", 2, None, priority=8)  # relinquish
    assert d.writes[-1]["value"] == [None]
    with pytest.raises(ToolFailure, match="write-access-denied"):
        tb["bacnet_write_property"](cid, "AI", 1, 3.0)
    with pytest.raises(ToolFailure, match="priority must be 1..16"):
        tb["bacnet_write_property"](cid, "AV", 2, 1.0, priority=17)


def test_no_reply_and_wrong_connection_type(mt):
    m, tb = mt
    srv = UdpServer(lambda data, addr: [])
    try:
        cid = open_loopback_udp(m, srv.port)
        with pytest.raises(ToolFailure, match="no reply"):
            tb["bacnet_read_property"](cid, "AI", 1, timeout=0.2)
    finally:
        srv.close()
    sim = tb["open_sim"]("echo")["connection"]
    with pytest.raises(ToolFailure, match="open_udp"):
        tb["bacnet_read_property"](sim, "AI", 1)


def test_bacnet_decode_tool(mt):
    _, tb = mt
    r = tb["bacnet_decode"]("81 0b 00 08 01 00 10 08")
    assert r["bvlc"] == "Original-Broadcast-NPDU" and r["apdu"]["service"] == "who-Is"


# ----------------------------------------------------------------- MS/TP


def test_mstp_crc_vectors():
    # ASHRAE 135 Annex G.1 example: token frame from node 0x05 to node 0x10 has header CRC 0x8C.
    assert mstp.build_frame(0, 0x10, 0x05).hex(" ") == "55 ff 00 10 05 00 00 8c"
    # Receiver check: running CRC over the header and its CRC byte leaves 0x55.
    crc = 0xFF
    for b in bytes([0x00, 0x10, 0x05, 0x00, 0x00, 0x8C]):
        crc = mstp._hcrc(b, crc)
    assert crc == 0x55
    # Annex G.2 example data 01 22 30: CRC register 0x42EF, transmitted as its complement 0xBD10 (10 BD).
    assert mstp.data_crc(bytes([0x01, 0x22, 0x30])) == 0xBD10
    for data in (b"123456789", bytes(range(30))):
        assert mstp.data_crc(data) == ALGORITHMS["crc16_x25"].fn(data)


def _trunk() -> bytes:
    who_is = bacnet.npdu(False) + bacnet.who_is()
    i_am = bacnet.npdu(False) + bytes([0x10, 0x00]) + bacnet._tag(bacnet.OBJECTID, False, 4) + (bacnet.objid_value(8, 4001)).to_bytes(4, "big") + bacnet.app_encode(480, "unsigned") + bacnet.app_encode(3, "enumerated") + bacnet.app_encode(5, "unsigned")
    frames = [
        mstp.build_frame(0, 2, 1),
        mstp.build_frame(1, 3, 2),
        mstp.build_frame(1, 4, 2),
        mstp.build_frame(0, 1, 2),
        mstp.build_frame(6, 255, 1, who_is),
        mstp.build_frame(6, 255, 2, i_am),
        mstp.build_frame(0, 2, 1),
        mstp.build_frame(2, 2, 3),
    ]
    bad = bytearray(mstp.build_frame(0, 9, 8))
    bad[7] ^= 0x01
    return b"\xff" + b"".join(frames[:3]) + bytes(bad) + b"".join(frames[3:])


def test_mstp_decode_and_summary(mt):
    _, tb = mt
    r = tb["mstp_decode"](_trunk().hex())
    s = r["summary"]
    assert s["frames"] == 8 and s["header_crc_errors"] == 1
    assert s["masters"] == [1, 2, 3]
    assert s["answered_poll_for_master"] == [3]
    assert s["devices_from_i_am"] == [{"mac": 2, "device_instance": 4001, "vendor_id": 5}]
    data_frames = [f for f in r["frames"] if f["type_id"] == 6]
    assert data_frames[0]["bacnet"]["apdu"]["service"] == "who-Is"
    corrupt = bytearray(mstp.build_frame(6, 255, 1, b"\x01\x00\x10\x08"))
    corrupt[-1] ^= 0xFF
    frames, stats = mstp.find_frames(bytes(corrupt))
    assert frames[0][1]["data_crc_error"] and stats["data_crc_errors"] == 1


def test_mstp_listen_on_serial(mt):
    m, tb = mt

    class Silent:
        def feed(self, data):
            return b""

    t = StreamTransport(Silent(), baudrate=38400)
    cid = add_connection(m, "mstp1", t)
    t.push(_trunk())
    r = tb["mstp_listen"](cid, 0.3)
    assert r["masters"] == [1, 2, 3] and r["bytes"] == len(_trunk())
    assert any("Max_Master" in h for h in r["hints"])
    empty = tb["mstp_listen"](cid, 0.1)
    assert empty["frames"] == 0 and "baud" in empty["hints"][0]
