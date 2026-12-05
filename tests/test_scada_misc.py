"""SNMP, KNXnet/IP discovery and the SCADA stream recognisers."""

from __future__ import annotations

import pytest

from wirepilot.connection import ConnectionManager
from wirepilot.protocols import bacnet, dnp3, iec101, iec104, knx, mstp, snmp
from wirepilot.protocols.recognize_scada import recognize
from wirepilot.tools import ToolFailure, build_toolbox
from test_scada_fakes import FakeKnxInterface, FakeSnmpAgent, UdpServer, open_loopback_udp


@pytest.fixture
def mt():
    m = ConnectionManager()
    yield m, build_toolbox(m)
    m.close_all()


@pytest.fixture
def agent():
    a = FakeSnmpAgent()
    srv = UdpServer(a.handle)
    yield a, srv
    srv.close()


# ----------------------------------------------------------------- SNMP codec


def test_snmp_get_request_bytes():
    # SNMPv1 GetRequest, community "public", request-id 1, sysDescr.0, assembled by hand per X.690:
    # 30 26 | 02 01 00 | 04 06 "public" | A0 19 | 02 01 01 | 02 01 00 | 02 01 00 | 30 0E 30 0C 06 08 2B 06 01 02 01 01 01 00 05 00
    msg = snmp.build_message(snmp.GET, 1, [("1.3.6.1.2.1.1.1.0", snmp.tlv(snmp.NULL, b""))], "public", "1")
    assert msg.hex(" ") == "30 26 02 01 00 04 06 70 75 62 6c 69 63 a0 19 02 01 01 02 01 00 02 01 00 30 0e 30 0c 06 08 2b 06 01 02 01 01 01 00 05 00"
    p = snmp.parse_message(msg)
    assert p["pdu"] == "GetRequest" and p["varbinds"][0]["name"] == "sysDescr.0"


def test_ber_integers_oids_lengths():
    assert snmp.enc_int(0) == b"\x02\x01\x00"
    assert snmp.enc_int(127) == b"\x02\x01\x7f" and snmp.enc_int(128) == b"\x02\x02\x00\x80"
    assert snmp.enc_int(-1) == b"\x02\x01\xff" and snmp.enc_int(-128) == b"\x02\x01\x80"
    assert snmp.enc_uint(0xFFFFFFFF, snmp.COUNTER32) == b"\x41\x05\x00\xff\xff\xff\xff"
    # OID arc >= 128 uses base-128 continuation: 1.3.6.1.4.1.318 -> 2B 06 01 04 01 82 3E
    assert snmp.enc_oid("1.3.6.1.4.1.318") == bytes.fromhex("06072b06010401823e")
    assert snmp.dec_oid(bytes.fromhex("2b06010401823e")) == "1.3.6.1.4.1.318"
    assert snmp.parse_oid("sysName.0") == [1, 3, 6, 1, 2, 1, 1, 5, 0]
    long = snmp.tlv(snmp.OCTET_STRING, b"x" * 300)
    assert long[:4] == b"\x04\x82\x01\x2c"
    assert snmp.read_tlv(long, 0)[1] == b"x" * 300
    assert snmp.name_of("1.3.6.1.4.1.318.1.3") == "enterprises.318 (APC (Schneider Electric)).1.3"
    with pytest.raises(ValueError):
        snmp.parse_oid("noSuchName.0")


# ----------------------------------------------------------------- SNMP client


def test_snmp_get_walk_bulk_set(mt, agent):
    m, tb = mt
    a, srv = agent
    cid = open_loopback_udp(m, srv.port)
    r = tb["snmp_get"](cid, ["sysDescr.0", "1.3.6.1.2.1.1.3.0", "sysObjectID.0"])
    vb = {v["name"]: v for v in r["varbinds"]}
    assert vb["sysDescr.0"]["value"] == "Fake UPS Network Card"
    assert vb["sysUpTime.0"]["uptime"] == "1d 00:00:01"
    assert vb["sysObjectID.0"]["value_name"].startswith("enterprises.318")
    missing = tb["snmp_get"](cid, ["1.3.6.1.2.1.1.99.0"])["varbinds"][0]
    assert missing["type"] == "noSuchObject"
    nxt = tb["snmp_get_next"](cid, ["sysName"])["varbinds"][0]
    assert nxt["name"] == "sysName.0" and nxt["value"] == "ups-01"
    w = tb["snmp_walk"](cid, "ifTable")
    assert w["complete"] and w["count"] == 8
    ifs = w["interfaces"]
    assert ifs[0]["ifDescr"] == "eth1" and ifs[0]["ifOperStatus"] == "up" and ifs[1]["ifOperStatus"] == "down"
    b = tb["snmp_get_bulk"](cid, ["system"], max_repetitions=3)
    assert [v["name"] for v in b["varbinds"]] == ["sysDescr.0", "sysObjectID.0", "sysUpTime.0"]
    s = tb["snmp_set"](cid, "sysLocation.0", "Pump house", "s")
    assert s["varbinds"][0]["value"] == "Pump house" and a.sets[-1][0] == "1.3.6.1.2.1.1.6.0"
    with pytest.raises(ToolFailure, match="notWritable"):
        tb["snmp_set"](cid, "1.3.6.1.2.1.1.77.0", 1, "i")


def test_snmp_v1_walk_and_identify(mt, agent):
    m, tb = mt
    a, srv = agent
    cid = open_loopback_udp(m, srv.port)
    w = tb["snmp_walk"](cid, "upsMIB", version="1")
    assert w["complete"] and [r["name"] for r in w["rows"]][:2] == ["upsIdentManufacturer.0", "upsBatteryStatus.0"]
    assert w["rows"][1]["meaning"] == "batteryNormal"
    idn = tb["snmp_identify"](cid)
    assert idn["sysName"] == "ups-01" and idn["ifNumber"] == 2
    assert idn["ups"]["upsBatteryStatus.0"] == "batteryNormal" and idn["ups"]["upsOutputSource.0"] == "normal"
    assert idn["ups"]["upsEstimatedChargeRemaining.0"] == 97


def test_snmp_wrong_community_times_out(mt, agent):
    m, tb = mt
    a, srv = agent
    cid = open_loopback_udp(m, srv.port)
    with pytest.raises(ToolFailure, match="wrong community"):
        tb["snmp_get"](cid, ["sysName.0"], community="nope", timeout=0.2)
    with pytest.raises(ToolFailure, match="wrong community"):  # SET with the read community is ignored
        tb["snmp_set"](cid, "sysName.0", "x", "s", community="public", timeout=0.2)


# ----------------------------------------------------------------- KNX


def test_knx_frames():
    assert knx.search_request("192.168.1.10", 50000).hex(" ") == "06 10 02 01 00 0e 08 01 c0 a8 01 0a c3 50"
    assert knx.individual_address(0x1101) == "1.1.1"


def test_knx_describe_and_search(mt):
    _, tb = mt
    fake = FakeKnxInterface()
    srv = UdpServer(fake.handle)
    try:
        d = tb["knx_describe"]("127.0.0.1", srv.port, bind_ip="127.0.0.1", timeout=0.5)
        assert d["name"] == "Fake KNX IP Router" and d["individual_address"] == "1.1.1" and d["medium"] == "TP1"
        assert {f["family"] for f in d["service_families"]} == {"core", "device management", "tunnelling", "routing"}
        s = tb["knx_search"]("127.0.0.1", srv.port, timeout=0.5, bind_ip="127.0.0.1")
        assert s["devices"][0]["mac"] == "00:24:de:01:02:03" and s["devices"][0]["control_endpoint"] == "127.0.0.1:3671"
        assert fake.requests[0]["hpai"].startswith("127.0.0.1:")
    finally:
        srv.close()


def test_knx_no_reply(mt):
    _, tb = mt
    srv = UdpServer(lambda data, addr: [])
    try:
        with pytest.raises(ToolFailure, match="no DESCRIPTION_RESPONSE"):
            tb["knx_describe"]("127.0.0.1", srv.port, bind_ip="127.0.0.1", timeout=0.2)
    finally:
        srv.close()


# ----------------------------------------------------------------- recognisers


def test_recognize_dnp3():
    req = dnp3.link_frame(0xC4, 10, 1, bytes([0xC0]) + dnp3.apdu_request(1, 0, dnp3.read_class_objects([1, 2, 3, 0])))
    rsp = dnp3.link_frame(0x44, 1, 10, bytes([0xC0, 0xC0, 0x81, 0x00, 0x00]))
    r = recognize(b"\x00\x01" + req + rsp)
    d = [x for x in r if x["protocol"] == "DNP3"][0]
    assert d["frames"] == 2 and d["masters"] == [1] and d["outstations"] == [10]
    assert "READ" in d["examples"][0]["meaning"]
    assert d["coverage"] > 0.9


def test_recognize_iec104():
    data = iec104.apci_u("STARTDT act") + iec104.apci_u("STARTDT con") + iec104.apci_i(0, 0, iec104.interrogation_asdu(1)) + iec104.apci_s(1)
    r = recognize(data)
    d = [x for x in r if x["protocol"] == "IEC 60870-5-104"][0]
    assert d["frames"] == 4 and "C_IC_NA_1" in d["examples"][2]["meaning"]
    assert not any(x["protocol"].startswith("IEC 60870-5-101") for x in r)


def test_recognize_iec101_and_mstp():
    ft = iec101.fixed_frame(0x49, 1) + iec101.fixed_frame(0x0B, 1) + iec101.variable_frame(0x73, 1, iec104.interrogation_asdu(1, cot_size=1, ca_size=1, ioa_size=2))
    r = recognize(ft)
    d = [x for x in r if x["protocol"].startswith("IEC 60870-5-101")][0]
    assert d["frames"] == 3 and d["variable_frames"] == 1
    assert not any(x["protocol"] == "IEC 60870-5-104" for x in r)
    ms = mstp.build_frame(0, 2, 1) + mstp.build_frame(0, 1, 2) + mstp.build_frame(6, 255, 1, bacnet.npdu(False) + bacnet.who_is())
    r2 = recognize(ms)
    m = [x for x in r2 if x["protocol"] == "BACnet MS/TP"][0]
    assert m["frames"] == 3 and m["masters"] == [1, 2] and "who-Is" in m["examples"][2]["meaning"]


def test_recognize_nothing_in_noise_and_text():
    import random

    rng = random.Random(4)
    noise = bytes(rng.randrange(256) for _ in range(4000))
    assert recognize(noise) == []
    assert recognize(b"$GPGGA,123519,4807.038,N*47\r\nhello world\r\n") == []
    assert recognize(b"") == []
