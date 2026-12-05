import struct
import time

import pytest

from wirepilot import checksums
from wirepilot.analysis import analyze_bytes, find_modbus_rtu_frames
from wirepilot.connection import ConnectionManager
from wirepilot.library import Library
from wirepilot.protocols import modbus, uss
from wirepilot.tools import ToolFailure, build_toolbox
from wirepilot.util import parse_data, to_escaped


@pytest.fixture
def tb():
    m = ConnectionManager()
    yield build_toolbox(m)
    m.close_all()


# ----------------------------------------------------------------- util / checksums


def test_parse_data_formats():
    assert parse_data("01 03 0x00,0A", "hex") == b"\x01\x03\x00\x0a"
    assert parse_data("AT\\r\\n\\x02", "ascii") == b"AT\r\n\x02"
    assert to_escaped(b"OK\r\n\x02") == "OK\\r\\n\\x02"
    with pytest.raises(ValueError):
        parse_data("123", "hex")


def test_crc_check_values():
    # Standard check values over "123456789" (CRC catalogue)
    d = b"123456789"
    expect = {
        "crc16_modbus": 0x4B37,
        "crc16_ccitt_false": 0x29B1,
        "crc16_xmodem": 0x31C3,
        "crc16_kermit": 0x2189,
        "crc16_x25": 0x906E,
        "crc16_arc": 0xBB3D,
        "crc16_dnp": 0xEA82,
        "crc16_usb": 0xB4C8,
        "crc8": 0xF4,
        "crc8_maxim": 0xA1,
        "crc8_sae_j1850": 0x4B,
        "crc32": 0xCBF43926,
        "crc32c": 0xE3069283,
    }
    for name, v in expect.items():
        assert checksums.ALGORITHMS[name].fn(d) == v, name


def test_checksum_identify_modbus_frame():
    frame = modbus.rtu_frame(1, modbus.pdu_read(3, 0, 10))
    assert frame.hex(" ") == "01 03 00 00 00 0a c5 cd"
    m = checksums.identify(frame)
    assert m[0]["algorithm"] == "crc16_modbus" and m[0]["byte_order"] == "little"


# ----------------------------------------------------------------- modbus


def test_modbus_framing_roundtrip():
    pdu = modbus.pdu_write_registers(10, [1, 2, 0xFFFF])
    assert modbus.rtu_crc_ok(modbus.rtu_frame(7, pdu))
    a = modbus.ascii_frame(7, pdu)
    assert a.startswith(b":07") and a.endswith(b"\r\n")
    assert modbus.ascii_decode(a) == bytes([7]) + pdu
    t = modbus.tcp_frame(5, 1, pdu)
    assert struct.unpack(">HHHB", t[:7]) == (5, 0, len(pdu) + 1, 1)


def test_decode_registers():
    regs = list(struct.unpack(">HH", struct.pack(">f", 230.5)))
    assert modbus.decode_registers(regs, "float32")[0] == pytest.approx(230.5)
    assert modbus.decode_registers(list(reversed(regs)), "float32", "little")[0] == pytest.approx(230.5)
    assert modbus.decode_registers([0xFFFE], "int16") == [-2]


def test_datastore_exceptions():
    ds = modbus.ModbusDataStore(size=100)
    assert ds.process(modbus.pdu_read(3, 99, 2))[0] == 0x83  # out of range -> exception 2
    assert ds.process(bytes([0x63]))[0] == 0xE3  # unknown function -> exception 1


# ----------------------------------------------------------------- connection + sim


def test_modbus_over_sim(tb):
    c = tb["open_sim"]("modbus", 19200, "8E1")["connection"]
    r = tb["modbus_read"](c, 1, 0, 5)
    assert r["registers"] == [0, 11, 22, 33, 44]
    tb["modbus_write"](c, 1, 50, [1234], fc=6)
    assert tb["modbus_read"](c, 1, 50, 1)["registers"] == [1234]
    with pytest.raises(ToolFailure, match="illegal data address"):
        tb["modbus_read"](c, 1, 9999, 5)
    with pytest.raises(ToolFailure, match="no response"):
        tb["modbus_read"](c, 2, 0, 1, timeout=0.2)
    dev = tb["modbus_device_id"](c, 1)
    assert dev["objects"]["VendorName"] == "wirepilot"


def test_modbus_line_scan_finds_settings(tb):
    c = tb["open_sim"]("modbus", 9600, "8N1")["connection"]
    r = tb["modbus_line_scan"](c, bauds=[9600, 19200], framings=["8N1", "8E1"], units=[1], timeout=0.08)
    assert r["applied"] == {"baudrate": 19200, "framing": "8E1", "unit": 1}


def test_echo_is_learned_and_stripped(tb):
    """A 2-wire RS-485 adapter echoes; modbus must still work. Simulated with an echo + modbus pair."""
    from wirepilot.transports.base import Frame
    from wirepilot.transports.sim import SimTransport

    class EchoingModbus(SimTransport):
        def write(self, data, **meta):
            with self._lock:
                self._rx.append(bytes(data))  # echo first
            super().write(data, **meta)

    from wirepilot.connection import Connection

    conn = Connection("e1", EchoingModbus("modbus"))
    conn.start()
    try:
        client = modbus.ModbusClient(conn, unit=1, timeout=0.5)
        assert client.read_registers(0, 2) == [0, 11]
        assert conn.echo is True
        assert client.write_register(5, 77)["value"] == 77  # reply identical to request
    finally:
        conn.stop()
    _ = Frame


def test_scpi_sim(tb):
    c = tb["open_sim"]("scpi", 19200)["connection"]
    assert tb["scpi_query"](c, "*IDN?")["reply"].startswith("ARWIC,WIREPILOT-SIM-DMM")
    tb["scpi_query"](c, "BOGUS")
    time.sleep(0.05)
    assert "Undefined header" in tb["scpi_query"](c, "SYST:ERR?")["reply"]


def test_serial_loopback_url(tb):
    c = tb["open_serial"]("loop://", 115200)["connection"]
    r = tb["transact"](c, "hello\\r\\n", until="\\n", strip_echo=False)
    assert r["reply"]["ascii"] == "hello\\r\\n"
    lt = tb["loopback_test"](c, count=3)
    assert lt["ok"], lt
    log = tb["traffic_log"](c)
    assert any(e["dir"] == "tx" for e in log["events"])


def test_autobaud_passive_nmea():
    """Feed NMEA into a loop:// port at the 'right' speed only: autobaud must pick it."""
    from wirepilot.connection import Connection
    from wirepilot.diagnostics import autobaud
    from wirepilot.transports.serial_port import SerialTransport

    class Talker(SerialTransport):
        def read(self, timeout):
            frames = super().read(timeout)
            if self.settings["baudrate"] == 4800:
                self._ser.write(b"$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47\r\n")
            else:
                self._ser.write(bytes([0xF8, 0x00, 0xFE, 0x80]))
            return frames

    c = Connection("t", Talker("loop://", 9600))
    c.start()
    try:
        r = autobaud(c, bauds=[9600, 19200, 4800], listen_s=0.3)
        assert r["best"]["baudrate"] == 4800 and r["applied"]
    finally:
        c.stop()


def test_can_virtual(tb):
    pytest.importorskip("can")
    a = tb["open_can"]("virtual", "t1")["connection"]
    b = tb["open_can"]("virtual", "t1")["connection"]
    tb["can_send"](a, 0x701, "05")
    r = tb["can_read"](b, timeout=1.0)
    assert r["frames"][0]["canopen"] == {"type": "heartbeat", "node": 1, "state": "operational"}
    an = tb["analyze_can"](b)
    assert an["ids"][0]["id"] == "0x701"


def test_canopen_sdo_over_virtual(tb):
    pytest.importorskip("can")
    import threading

    import can

    from wirepilot.protocols import canopen

    stop = threading.Event()

    def node():  # minimal CANopen node 5 answering SDO reads of 0x1000 and 0x1008 (segmented)
        bus = can.Bus(interface="virtual", channel="co")
        name = b"TestServo"
        seg_pos = 0
        while not stop.is_set():
            m = bus.recv(0.05)
            if not m or m.arbitration_id != 0x605:
                continue
            d = bytes(m.data)
            idx = d[1] | d[2] << 8
            if d[0] == 0x40 and idx == 0x1000:
                bus.send(can.Message(arbitration_id=0x585, data=bytes([0x43, 0x00, 0x10, 0]) + (0x00020192).to_bytes(4, "little"), is_extended_id=False))
            elif d[0] == 0x40 and idx == 0x1008:
                seg_pos = 0
                bus.send(can.Message(arbitration_id=0x585, data=bytes([0x41, 0x08, 0x10, 0]) + len(name).to_bytes(4, "little"), is_extended_id=False))
            elif d[0] & 0xE0 == 0x60:
                chunk = name[seg_pos : seg_pos + 7]
                seg_pos += 7
                last = seg_pos >= len(name)
                cmd = (d[0] & 0x10) | ((7 - len(chunk)) << 1) | (1 if last else 0)
                bus.send(can.Message(arbitration_id=0x585, data=bytes([cmd]) + chunk.ljust(7, b"\0"), is_extended_id=False))
            elif d[0] == 0x40:
                bus.send(can.Message(arbitration_id=0x585, data=bytes([0x80, d[1], d[2], d[3]]) + (0x06020000).to_bytes(4, "little"), is_extended_id=False))
        bus.shutdown()

    t = threading.Thread(target=node, daemon=True)
    t.start()
    try:
        c = tb["open_can"]("virtual", "co")["connection"]
        time.sleep(0.05)
        assert tb["canopen_sdo_read"](c, 5, 0x1000, 0, "u32")["value"] == 0x00020192
        assert tb["canopen_sdo_read"](c, 5, 0x1008, 0, "str")["value"] == "TestServo"
        with pytest.raises(ToolFailure, match="does not exist"):
            tb["canopen_sdo_read"](c, 5, 0x2000)
        assert canopen.decode_frame(0x085, bytes([0x10, 0x23, 0x01, 0, 0])) ["type"] == "EMCY"
    finally:
        stop.set()


# ----------------------------------------------------------------- analysis


def test_analysis_detects_modbus_and_noise():
    req = modbus.rtu_frame(1, modbus.pdu_read(3, 0, 2))
    rsp = modbus.rtu_frame(1, bytes([3, 4, 0, 1, 0, 2]))
    frames = find_modbus_rtu_frames(b"\x00" + req + rsp)
    assert [f for _, f in frames] == [req, rsp]
    a = analyze_bytes(req + rsp)
    assert a["detected"][0]["protocol"] == "Modbus RTU"
    noise = analyze_bytes(bytes([0x00, 0xFF, 0xF8, 0x80] * 10))
    assert "baud" in noise["findings"][0]


def test_uss_roundtrip():
    f = uss.build(3, uss.pkw_read(700), (0x047E, 0))
    p = uss.parse(f)
    assert p["address"] == 3 and p["pkw"]["pnu"] == 700 and p["pkw"]["ak"] == 6
    a = analyze_bytes(f)
    assert any(d["protocol"] == "Siemens USS" for d in a["detected"])


# ----------------------------------------------------------------- library


def test_library_loads_and_hookup():
    lib = Library.load()
    assert not lib.errors
    assert "allen-bradley-powerflex-525" in lib.devices
    assert lib.search("powerflex")[0]["id"] == "allen-bradley-powerflex-525"
    h = lib.hookup("siemens-sinamics-v20", host="pi")
    assert h["plans"][0]["suggested_adapters"]
    assert any(a["id"] == "waveshare-rs485-can-hat" for p in h["plans"] for a in p.get("suggested_adapters", []))
    assert lib.adapters_for_usb(0x0403, 0x6001)
    for kind in ("devices", "adapters", "protocols"):
        for eid, e in getattr(lib, kind).items():
            assert "name" in e or "model" in e, eid
    # every protocol named by a device exists in the library
    for d in lib.devices.values():
        for p in d.get("protocols", []):
            assert p in lib.protocols, (d["id"], p)
