"""Rockwell / Allen-Bradley: EtherNet/IP, CIP, Logix tags, PCCC over EtherNet/IP, drive parameters.
All against in-process fakes on 127.0.0.1 (see test_rockwell_fakes.py)."""

from __future__ import annotations

import socket
import struct

import pytest

from wirepilot.connection import ConnectionManager
from wirepilot.protocols import cip, enip, logix, pccc
from wirepilot.tools import ToolFailure, build_toolbox
from test_rockwell_fakes import FakeEnipServer


@pytest.fixture
def tb():
    m = ConnectionManager()
    yield build_toolbox(m)
    m.close_all()


@pytest.fixture
def server():
    s = FakeEnipServer("controllogix", cpu_slot=0)
    yield s
    s.close()


def _open(tb, srv):
    return tb["open_tcp"]("127.0.0.1", srv.port)["connection"]


# ----------------------------------------------------------------- byte layouts against published sequences


def test_register_session_bytes():
    # RegisterSession as it appears in every EtherNet/IP capture: command 0x0065, length 4,
    # session 0, status 0, context, options 0, then protocol version 1 and option flags 0.
    pkt = enip.register_session_request(b"\x00" * 8)
    assert pkt.hex(" ") == "65 00 04 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 01 00 00 00"
    assert enip.list_identity_request()[:4] == b"\x63\x00\x00\x00" and len(enip.list_identity_request()) == 24


def test_unconnected_send_identity_bytes():
    # Get_Attributes_All of the Identity object in backplane slot 0, wrapped in Unconnected Send.
    # Same structure as public captures of RSLinx/pylogix/pycomm3 browsing a 1756 chassis
    # (52 02 20 06 24 01 <tick> <ticks> 06 00 01 02 20 01 24 01 01 00 01 00); the priority/tick
    # bytes 0A 05 are our choice.
    msg = cip.unconnected_send(cip.request(0x01, cip.logical_path(1, 1)), cip.parse_route("1,0"))
    assert msg.hex(" ") == "52 02 20 06 24 01 0a 05 06 00 01 02 20 01 24 01 01 00 01 00"


def test_read_tag_request_bytes():
    # Read Tag of the DINT "TotalCount", one element: example in Rockwell 1756-PM020
    # (recalled from the publication's Read Tag Service example, not re-checked against the PDF).
    path, bit = logix.tag_path("TotalCount")
    assert bit is None
    assert cip.request(0x4C, path, struct.pack("<H", 1)).hex(" ") == "4c 06 91 0a 54 6f 74 61 6c 43 6f 75 6e 74 01 00"


def test_epath_encodings():
    assert cip.logical_path(1, 1).hex(" ") == "20 01 24 01"
    assert cip.logical_path(0x0F, 300, 1).hex(" ") == "20 0f 25 00 2c 01 30 01"
    assert cip.logical_path(0x6B, 70000).hex(" ") == "20 6b 26 00 70 11 01 00"
    # odd-length symbol padded; array index and member
    assert logix.tag_path("Tag[3].Member")[0].hex(" ") == "91 03 54 61 67 00 28 03 91 06 4d 65 6d 62 65 72"
    assert logix.tag_path("Arr[300]")[0].hex(" ") == "91 03 41 72 72 00 29 00 2c 01"
    assert logix.tag_path("M[1,2]")[0].hex(" ") == "91 01 4d 00 28 01 28 02"
    segs, bit = logix.split_tag("Program:Main.Recipe[2].Time.5")
    assert segs == [("Program:Main", []), ("Recipe", [2]), ("Time", [])] and bit == 5
    # routes: backplane slot, and out an Ethernet port to an IP address (extended link address, padded)
    assert cip.parse_route("1,3").hex() == "0103"
    r = cip.parse_route("1,1,2,10.0.0.9,1,0")
    assert r.hex(" ") == "01 01 12 08 31 30 2e 30 2e 30 2e 39 01 00"
    assert cip.route_text(r) == "1,1,2,10.0.0.9,1,0"
    assert cip.parse_route("2,192.168.1.10").hex(" ") == "12 0c 31 39 32 2e 31 36 38 2e 31 2e 31 30"
    assert len(cip.parse_route("2,10.0.0.10")) % 2 == 0  # 11 chars -> padded
    with pytest.raises(ValueError):
        cip.parse_route("1")


def test_reply_and_status_text():
    r = cip.parse_reply(bytes([0xCC, 0, 0xFF, 1, 0x05, 0x21]))
    assert r.general == 0xFF and r.extended == [0x2105]
    assert "number of elements extends beyond the end" in r.describe()
    msg = cip.describe_status(0x05, [], 0x4C)
    assert "path destination unknown" in msg and "slot number in the route path" in msg
    assert "embedded service error" in cip.describe_status(0x1E)
    assert "0x0204" in cip.describe_status(0x01, [0x0204]) and "check the slot number" in cip.describe_status(0x01, [0x0204])


def test_multiple_service_layout():
    a = bytes([0x0E, 0x03, 0x20, 0x01, 0x24, 0x01, 0x30, 0x01])
    b = bytes([0x0E, 0x03, 0x20, 0x01, 0x24, 0x01, 0x30, 0x07])
    m = cip.multiple_service([a, b])
    # 0A 02 20 02 24 01, count 2, offsets 6 and 14 (from the count field)
    assert m[:12].hex(" ") == "0a 02 20 02 24 01 02 00 06 00 0e 00"
    reps = cip.parse_multiple_reply(struct.pack("<HHH", 2, 6, 12) + bytes([0x8E, 0, 0, 0, 1, 0]) + bytes([0x8E, 0, 0x14, 0]))
    assert reps[0].data == b"\x01\x00" and reps[1].general == 0x14


def test_list_identity_parse():
    name = b"1769-L33ER/A LOGIX5333ER"
    item = struct.pack("<H", 1) + struct.pack(">HH4s8s", 2, 44818, socket.inet_aton("192.168.1.10"), b"\x00" * 8) + struct.pack("<HHHBBHI", 1, 0x0E, 0x9B, 30, 11, 0x3060, 0x60C2D3E4) + bytes([len(name)]) + name + b"\x03"
    body = struct.pack("<HHH", 1, 0x0C, len(item)) + item
    pkt = enip.header(0x63, len(body)) + body
    (ident,) = enip.parse_list_identity(pkt)
    assert ident["ip"] == "192.168.1.10" and ident["product_name"] == name.decode() and ident["revision"] == "30.011"
    assert ident["vendor"].startswith("Rockwell") and "programmable logic controller" in ident["device_type"] and ident["state"] == 3
    # diagnostics keeps working through the moved parser
    from wirepilot import diagnostics

    assert diagnostics._parse_list_identity(pkt)[0]["serial"] == "0x60C2D3E4"
    assert diagnostics._enip_list_identity_request() == enip.list_identity_request()


def test_identity_decode():
    raw = struct.pack("<HHHBBHI", 1, 0x0E, 168, 33, 11, 0x3064, 0x00ABCDEF) + b"\x0b1756-L83E/B"
    d = cip.decode_identity(raw)
    assert d["product_name"] == "1756-L83E/B" and d["revision"] == "33.011" and "major fault" not in d["status_flags"]
    assert d["extended_device_status"].startswith("at least one I/O connection in run mode")


# ----------------------------------------------------------------- ENIP session + generic CIP through the fake


def test_enip_identity_services_and_session(tb, server):
    c = _open(tb, server)
    ident = tb["enip_list_identity"](c)["identity"][0]
    assert ident["product_name"] == "1756-EN2T/D" and ident["ip"] == "127.0.0.1"
    svc = tb["enip_list_services"](c)["services"][0]
    assert svc["cip_over_tcp"] and svc["name"] == "Communications"
    s = tb["enip_session"](c, "register")
    assert s["registered"] and s["session_handle"]


def test_cip_identity_direct_and_routed(tb, server):
    c = _open(tb, server)
    assert tb["cip_identity"](c)["product_name"] == "1756-EN2T/D"
    cpu = tb["cip_identity"](c, "1,0")
    assert cpu["product_name"] == "1756-L83E/B" and cpu["frames"]["cip_tx"].startswith("52 02 20 06 24 01")
    with pytest.raises(ToolFailure, match="link address not valid"):
        tb["cip_identity"](c, "1,5")
    scan = tb["cip_scan_backplane"](c, slots=3, timeout=1.0)
    assert scan["controller_slots"] == [0] and scan["modules"][1]["product_name"] == "1756-EN2T/D"
    assert "empty_or_error" in scan["modules"][2]


def test_session_reregistered_after_device_drops_it(tb, server):
    c = _open(tb, server)
    tb["cip_identity"](c, "1,0")
    server.sessions.clear()  # device restarted: our handle is now invalid (status 0x64)
    assert tb["cip_identity"](c, "1,0")["product_name"] == "1756-L83E/B"


def test_reopened_connection_gets_new_session(tb, server):
    c1 = _open(tb, server)
    tb["cip_identity"](c1, "1,0")
    tb["close_connection"](c1)
    c2 = _open(tb, server)
    assert tb["cip_identity"](c2, "1,0")["product_name"] == "1756-L83E/B"
    with pytest.raises(ToolFailure, match="no connection"):
        tb["cip_identity"](c1, "1,0")


def test_cip_request_raw_and_errors(tb, server):
    c = _open(tb, server)
    r = tb["cip_request"](c, 0x01, "1/1", route="1,0")
    assert r["status"] == "0x00" and "1756-L83E/B" in bytes.fromhex(r["data"]).decode("latin-1")
    r = tb["cip_request"](c, 0x4C, "91 03 4e 6f 70 00", "01 00", route="1,0")
    assert r["status"] == "0x04" and "path segment error" in r["error"]
    # the EN2T itself does not do Logix services
    with pytest.raises(ToolFailure, match="service not supported"):
        tb["logix_read"](c, "TotalCount", route="")


def test_forward_open_connected_messaging(tb, server):
    c = _open(tb, server)
    fo = tb["cip_connect"](c, "1,0", connection_size=500)
    assert fo["o_t_connection_id"].startswith("0x7")
    r = tb["logix_read"](c, "TotalCount")
    assert r["value"] == 1234 and r["frames"]["mode"] == "connected"
    big = tb["logix_read"](c, "Big", count=300)
    assert big["value"][299] == 897
    assert tb["enip_session"](c)["class3_connection"]["route"] == "1,0"
    assert tb["cip_disconnect"](c)["closed"]
    assert tb["logix_read"](c, "TotalCount")["frames"]["mode"].startswith("unconnected")
    lfo = tb["cip_connect"](c, "1,0", connection_size=4002)
    assert lfo["large_forward_open"]
    tb["cip_disconnect"](c)


# ----------------------------------------------------------------- Logix tags


def test_logix_read_types(tb, server):
    c = _open(tb, server)
    assert tb["logix_read"](c, "TotalCount")["value"] == 1234
    assert tb["logix_read"](c, "Rate")["value"] == pytest.approx(2.5)
    assert tb["logix_read"](c, "Flag")["value"] is True
    s = tb["logix_read"](c, "Msg")
    assert s["value"] == "hello" and s["type"] == "STRING"
    b = tb["logix_read"](c, "Bits")
    assert b["type"] == "DWORD" and b["bits"][0] and b["bits"][2] and b["bits"][31] and not b["bits"][1]
    st = tb["logix_read"](c, "Status.3")
    assert st["value"] is True and st["word_value"] == 10
    assert tb["logix_read"](c, "Status.0")["value"] is False
    u = tb["logix_read"](c, "Recipe")
    assert u["structure_handle"] == "0x1234" and u["value"] == "00 01 02 03 04 05 06 07"
    assert tb["logix_read"](c, "Recipe.Temp")["value"] == pytest.approx(72.5)
    assert tb["logix_read"](c, "Program:MainProgram.Speed")["value"] == 55
    with pytest.raises(ToolFailure, match="path segment error.*Program:"):
        tb["logix_read"](c, "NoSuchTag")
    with pytest.raises(ToolFailure, match="extends beyond the end"):
        tb["logix_read"](c, "Big[299]", count=5)


def test_logix_fragmented_array(tb, server):
    c = _open(tb, server)
    r = tb["logix_read"](c, "Big", count=300)
    assert r["service"] == "read_tag_fragmented" and r["value"][:3] == [0, 3, 6] and r["value"][-1] == 897
    frags = [m for m in server.requests if m[0] == 0x52]
    assert len(frags) == 10  # 1200 bytes in 120-byte replies
    assert tb["logix_read"](c, "Big[10]", count=2)["value"] == [30, 33]


def test_logix_read_many(tb, server):
    c = _open(tb, server)
    r = tb["logix_read_many"](c, ["TotalCount", "Rate", "Nope", "Status.1"])["results"]
    assert r[0]["value"] == 1234 and r[1]["value"] == pytest.approx(2.5)
    assert "path segment error" in r[2]["error"] and r[3]["value"] is True
    assert any(m[0] == 0x0A for m in server.requests)


def test_logix_write(tb, server):
    c = _open(tb, server)
    w = tb["logix_write"](c, "TotalCount", 99)
    assert w["type"] == "DINT" and tb["logix_read"](c, "TotalCount")["value"] == 99
    tb["logix_write"](c, "Rate", 3.75, data_type="REAL")
    assert tb["logix_read"](c, "Rate")["value"] == pytest.approx(3.75)
    tb["logix_write"](c, "Msg", "new text")
    assert tb["logix_read"](c, "Msg")["value"] == "new text"
    tb["logix_write"](c, "Big[5]", [7, 8, 9])
    assert tb["logix_read"](c, "Big[5]", count=3)["value"] == [7, 8, 9]
    big = list(range(1000, 1300))
    w = tb["logix_write"](c, "Big", big)
    assert w["service"] == "write_tag_fragmented"
    assert tb["logix_read"](c, "Big", count=300)["value"] == big
    tb["logix_write"](c, "Status.0", True)
    tb["logix_write"](c, "Status.1", False)
    assert tb["logix_read"](c, "Status")["value"] == 0b1001
    with pytest.raises(ToolFailure, match="data type in the request does not match"):
        tb["logix_write"](c, "TotalCount", 1, data_type="INT")
    with pytest.raises(ToolFailure, match="does not fit"):
        tb["logix_write"](c, "Program:MainProgram.Speed", 70000)


def test_logix_tag_list(tb, server):
    c = _open(tb, server)
    r = tb["logix_tag_list"](c)
    names = [t["name"] for t in r["tags"]]
    assert "TotalCount" in names and "Program:MainProgram.Speed" in names and "Local:1:I" in names
    assert "__hidden" not in names and "Map:Local" not in names and not any("Routine:" in n for n in names)
    assert r["programs"] == ["MainProgram"]
    big = next(t for t in r["tags"] if t["name"] == "Big")
    assert big["type"] == "DINT" and big["dimensions"] == 1
    assert next(t for t in r["tags"] if t["name"] == "Recipe")["type"].startswith("STRUCT")
    p = tb["logix_tag_list"](c, program="MainProgram")
    assert [t["name"] for t in p["tags"]] == ["Program:MainProgram.Speed"]
    assert len(tb["logix_tag_list"](c, include_system=True)["tags"]) > len(r["tags"])


def test_logix_cpu_in_other_slot_and_micro800():
    m = ConnectionManager()
    tb = build_toolbox(m)
    s3 = FakeEnipServer("controllogix", cpu_slot=3)
    mc = FakeEnipServer("micro800")
    try:
        c = tb["open_tcp"]("127.0.0.1", s3.port)["connection"]
        with pytest.raises(ToolFailure, match="slot number in the route path"):
            tb["logix_read"](c, "TotalCount")
        assert tb["logix_read"](c, "TotalCount", route="1,3")["value"] == 1234
        c2 = tb["open_tcp"]("127.0.0.1", mc.port)["connection"]
        assert tb["logix_read"](c2, "TotalCount", route="")["value"] == 1234
        with pytest.raises(ToolFailure, match="port not available"):
            tb["logix_read"](c2, "TotalCount", route="1,0")
    finally:
        m.close_all()
        s3.close()
        mc.close()


def test_logix_value_codecs():
    assert logix.decode_values(0xC3, None, struct.pack("<3h", -1, 2, 3), 3) == [-1, 2, 3]
    assert logix.encode_values(0xC1, None, [True, False, "true"]) == b"\xff\x00\xff"
    assert logix.decode_values(0xDA, None, b"\x03abc") == ["abc"]
    t = logix.decode_symbol_type(0x82C1 & 0x7FFF)
    assert t["type"] == "BOOL" and t["bit"] == 2
    assert logix.decode_symbol_type(0xA0C4)["dimensions"] == 1 and logix.decode_symbol_type(0x8FCE)["structure"]
    assert logix.classify_symbol("Local:2:O") == "io" and logix.classify_symbol("Task:MainTask") == "system"


# ----------------------------------------------------------------- PCCC over EtherNet/IP (MicroLogix / SLC 5/05)


@pytest.fixture
def slc_server():
    s = FakeEnipServer("slc")
    yield s
    s.close()


def test_pccc_request_bytes():
    # Typed logical read of N7:0, 2 bytes: CMD 0F, STS 00, TNS, FNC A2, size 02, file 07, type 89,
    # element 00, sub-element 00 (layout per 1770-6.5.16 and the open SLC drivers).
    a = pccc.parse_address("N7:0")
    assert (bytes([0x02]) + pccc.slc_address_fields(a)).hex(" ") == "02 07 89 00 00"
    a = pccc.parse_address("N300:260")
    assert pccc.slc_address_fields(a).hex(" ") == "ff 2c 01 89 ff 04 01 00"
    # Execute PCCC: 4B 02 20 67 24 01, requestor id length 7, vendor, serial, then the PCCC command
    sent = []

    class Rec:
        def request(self, service, path, data):
            sent.append(cip.request(service, path, data))
            return cip.CipReply(0xCB, 0, [], data[:7] + bytes([0x4F, 0]) + data[9:11] + b"\x2a\x00")

    cl = pccc.PcccClient(pccc.EnipPcccLink(Rec(), vendor_id=0x1234, serial=0x01020304))
    assert cl.read("N7:0")["value"] == 42
    assert sent[0][:13].hex(" ") == "4b 02 20 67 24 01 07 34 12 04 03 02 01"
    assert sent[0][13:15].hex(" ") == "0f 00" and sent[0][17:].hex(" ") == "a2 02 07 89 00 00"


def test_pccc_address_parser():
    p = pccc.parse_address
    assert (p("N7:10").file, p("N7:10").element, p("N7:10").type_code) == (7, 10, 0x89)
    b = p("B3/21")
    assert (b.element, b.bit) == (1, 5)
    t = p("T4:0.ACC")
    assert (t.sub_element, t.unit_size) == (2, 2)
    dn = p("T4:0/DN")
    assert (dn.sub_element, dn.bit) == (0, 13)
    assert p("C5:1.PRE").sub_element == 1 and p("R6:0/ER").bit == 11
    s = p("S:1/5")
    assert (s.file, s.element, s.bit) == (2, 1, 5)
    i = p("I:0.1/3")
    assert (i.file, i.element, i.sub_element, i.bit, i.type_code) == (1, 0, 1, 3, 0x8C)
    assert p("o:0").file == 0 and p("ST9:0").element_size == 84 and p("L10:1").type_code == 0x91
    for bad in ("X7:0", "ST:0", "F8:0/3", "N7:0.ACC", "T4:0.FOO", "N7"):
        with pytest.raises(ValueError):
            p(bad)


def test_pccc_over_enip(tb, slc_server):
    c = _open(tb, slc_server)
    assert tb["cip_identity"](c)["product_name"].startswith("1763-L16BWA")
    assert tb["pccc_read"](c, "N7:0", 5)["value"] == [0, 11, 22, 33, 44]
    assert tb["pccc_read"](c, "N7:50", 120)["value"][-1] == 169 * 11  # split over two requests
    assert tb["pccc_read"](c, "F8:1")["value"] == pytest.approx(-2.25)
    assert tb["pccc_read"](c, "B3:0/5")["value"] is True and tb["pccc_read"](c, "B3/1")["value"] is False
    tm = tb["pccc_read"](c, "T4:0")["value"]
    assert tm["EN"] and tm["DN"] is False and tm["PRE"] == 100 and tm["ACC"] == 42
    assert tb["pccc_read"](c, "T4:1/DN")["value"] is True
    assert tb["pccc_read"](c, "T4:0.ACC")["value"] == 42
    assert tb["pccc_read"](c, "ST9:0")["value"] == "HELLO"
    assert tb["pccc_read"](c, "L10:0", 2)["value"] == [70000, -5]
    assert tb["pccc_read"](c, "S:1")["value"] == 0x1234
    assert tb["pccc_read"](c, "I:0/0")["value"] is True
    tb["pccc_write"](c, "N7:3", [-7, 8])
    assert tb["pccc_read"](c, "N7:3", 2)["value"] == [-7, 8]
    tb["pccc_write"](c, "F8:2", 9.5)
    assert tb["pccc_read"](c, "F8:2")["value"] == pytest.approx(9.5)
    tb["pccc_write"](c, "T4:0.PRE", 250)
    assert tb["pccc_read"](c, "T4:0")["value"]["PRE"] == 250
    tb["pccc_write"](c, "B3:0/1", True)
    tb["pccc_write"](c, "B3:0/0", False)
    assert tb["pccc_read"](c, "B3:0")["value"] == 0x0022
    tb["pccc_write"](c, "ST9:0", "ABC")
    assert tb["pccc_read"](c, "ST9:0")["value"] == "ABC"
    d = tb["pccc_diagnostic_status"](c)
    assert any("1763-L16BWA" in t for t in d["text"])
    assert tb["pccc_command"](c, 0x06, 0x00, "01 02 03")["reply_data"] == "01 02 03"
    with pytest.raises(ToolFailure, match="EXT STS 0x06"):
        tb["pccc_read"](c, "N20:0")
    with pytest.raises(ToolFailure, match="EXT STS 0x11"):
        tb["pccc_read"](c, "F7:0")
    slc_server.slc.mode_program = True
    with pytest.raises(ToolFailure, match="program mode"):
        tb["pccc_write"](c, "N7:0", 1)
    with pytest.raises(ToolFailure, match="whole element"):
        tb["pccc_write"](c, "T4:0", 1)


def test_pccc_plc5_typed(tb, slc_server):
    # PLC-5 typed read/write encodings are unverified against real hardware: this checks our
    # encoder and parser agree with the fake, and the type/data parameter rules.
    c = _open(tb, slc_server)
    assert tb["pccc_read"](c, "N7:2", 3, plc5=True)["value"] == [22, 33, 44]
    assert tb["pccc_read"](c, "F8:0", plc5=True)["value"] == pytest.approx(1.5)
    tb["pccc_write"](c, "N7:4", [5, 6], plc5=True)
    assert tb["pccc_read"](c, "N7:4", 2)["value"] == [5, 6]
    assert pccc.type_param(4, 2) == b"\x42"
    assert pccc.type_param(9, 7) == b"\x97\x09"
    assert pccc.type_param(9, 13) == b"\x99\x09\x0d"
    assert pccc.parse_type_param(b"\x99\x09\x0d") == (9, 13, 3)
    assert pccc.plc5_system_address(pccc.parse_address("N7:0")).hex(" ") == "07 00 07 00"


def test_pccc_sts_text():
    assert "illegal command" in pccc.sts_text(0x10)
    assert "did not ACK" in pccc.sts_text(0x02)
    assert pccc.sts_text(0xF0, 0x06).startswith("PCCC STS 0xF0 EXT STS 0x06")


# ----------------------------------------------------------------- drives


@pytest.fixture
def drive_server():
    s = FakeEnipServer("drive")
    yield s
    s.close()


def test_drive_parameters(tb, drive_server):
    c = _open(tb, drive_server)
    r = tb["drive_param_read"](c, 41)
    assert r["value"] == 1000 and r["name"] == "Accel Time 1" and r["units"] == "Secs" and r["scaled_value"] == 10.0
    assert r["data_type"].endswith("UINT")
    tb["drive_param_write"](c, 41, "1500")
    assert tb["drive_param_read"](c, 41, details=False)["value"] == 1500
    with pytest.raises(ToolFailure, match="not enough data"):
        tb["drive_param_write"](c, 41, "7", dtype="uint8")
    with pytest.raises(ToolFailure, match="path destination unknown"):
        tb["drive_param_read"](c, 999)
    d = tb["drive_param_read"](c, 41, object="dpi")
    assert d["attribute"] == 9 and d["value"] == 1000
    tb["drive_param_write"](c, 41, "1200", object="dpi")
    assert tb["drive_param_read"](c, 41, object="dpi")["value"] == 1200
    g = tb["cip_get_attribute"](c, 0x0F, 37, 1, dtype="uint16")
    assert g["value"] == 6000
    tb["cip_set_attribute"](c, 0x0F, 37, 1, "5000", dtype="uint16")
    assert tb["cip_get_attribute"](c, 0x0F, 37, 7, dtype="short_string")["value"] == "Maximum Freq"
    assert tb["cip_get_attribute"](c, 0x0F, 37, 1)["value"] == 5000
    with pytest.raises(ToolFailure, match="attribute not settable"):
        tb["cip_set_attribute"](c, 0x0F, 37, 7, "00")
    assert tb["cip_get_attribute"](c, 1, 1)["raw"].startswith("01 00 7b 00")


def test_tools_reject_wrong_connection_kind(tb):
    c = tb["open_sim"]("echo")["connection"]
    with pytest.raises(ToolFailure, match="open_tcp"):
        tb["cip_identity"](c)
    with pytest.raises(ToolFailure, match="serial connections"):
        tb["df1_configure"](tb["open_tcp"]("127.0.0.1", _listener())["connection"])


def _listener() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    _keep.append(s)
    return s.getsockname()[1]


_keep: list[socket.socket] = []
