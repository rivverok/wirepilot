"""DF1 link layer (full and half duplex) and PCCC over DF1, against a fake processor transport."""

from __future__ import annotations

import itertools
import struct

import pytest

from wirepilot import checksums
from wirepilot.connection import Connection, ConnectionManager
from wirepilot.protocols import df1
from wirepilot.tools import ToolFailure, build_toolbox
from wirepilot.transports.base import Transport
from test_rockwell_fakes import FakeDf1Slave, FakeSlc

_ids = itertools.count(1)


@pytest.fixture
def env():
    m = ConnectionManager()
    tb = build_toolbox(m)

    def attach(transport: Transport) -> str:
        c = Connection(f"df1fake{next(_ids)}", transport)
        c.start()
        m._conns[c.id] = c
        return c.id

    yield tb, attach
    m.close_all()


# ----------------------------------------------------------------- framing


def test_crc_definition():
    # DF1 CRC is CRC-16 with polynomial 0x8005 reflected (0xA001), init 0: the catalogue's
    # CRC-16/ARC, whose check value over "123456789" is 0xBB3D. DF1 runs it over data + ETX.
    assert checksums.ALGORITHMS["crc16_arc"].fn(b"123456789") == 0xBB3D
    app = bytes([0x01, 0x00, 0x0F, 0x00, 0x01, 0x00, 0xA2, 0x02, 0x07, 0x89, 0x00, 0x00])
    f = df1.frame(app, "crc")
    assert f[:2] == b"\x10\x02" and f[-4:-2] == b"\x10\x03"
    assert struct.unpack("<H", f[-2:])[0] == checksums.ALGORITHMS["crc16_arc"].fn(app + b"\x03")
    # The table-driven CRC-16/ARC must match a bitwise DF1-style implementation (0xA001 shift register).
    crc = 0
    for b in app + b"\x03":
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    assert df1.crc(app) == crc


def test_bcc_and_stuffing():
    app = bytes([0x01, 0x00, 0x06, 0x00, 0x10, 0x00, 0x00, 0x10])
    f = df1.frame(app, "bcc")
    # every 0x10 in the data doubled; BCC over the unstuffed data only
    assert f == b"\x10\x02" + bytes([0x01, 0x00, 0x06, 0x00, 0x10, 0x10, 0x00, 0x00, 0x10, 0x10]) + b"\x10\x03" + bytes([(-sum(app)) & 0xFF])
    assert df1.bcc(b"\x01\x02\xfd") == 0x00
    assert df1.poll(0x10) == b"\x10\x05\x10\x10\xf0"
    hm = df1.frame_half_master(5, b"\x05\x00\x06", "bcc")
    assert hm[:5] == b"\x10\x01\x05\x10\x02" and hm[-1] == (-(5 + 5 + 0 + 6)) & 0xFF


def test_parser_tokens_and_partial_feed():
    app = bytes([0x00, 0x01, 0x4F, 0x00, 0x10, 0x00, 0x10, 0x10])
    stream = b"\xff" + df1.DLE_ACK + df1.frame(app, "crc") + df1.DLE_NAK + df1.DLE_ENQ + df1.DLE_EOT
    p = df1.Df1Parser("crc")
    toks = []
    for b in stream:  # one byte at a time, as a slow serial line delivers it
        toks += p.feed(bytes([b]))
    assert [t[0] for t in toks] == ["noise", "ack", "msg", "nak", "enq", "eot"]
    assert toks[2][1] == app and toks[2][2] is True
    bad = bytearray(df1.frame(app, "crc"))
    bad[-1] ^= 1
    assert df1.Df1Parser("crc").feed(bytes(bad))[0][2] is False
    hp = df1.Df1Parser("bcc", half_duplex_slave_side=True)
    t = hp.feed(df1.poll(7) + df1.frame_half_master(7, b"\x07\x00\x06\x00\x01\x00\x00", "bcc"))
    assert t[0] == ("poll", 7, True) and t[1][0] == "msg" and t[1][3] == 7 and t[1][2]


# ----------------------------------------------------------------- full duplex through the tools


def test_df1_full_duplex_read_write(env):
    tb, attach = env
    slc = FakeSlc()
    slc.files[7][1][2:4] = struct.pack("<h", 0x1010)  # forces DLE stuffing in the reply
    c = attach(FakeDf1Slave(slc))
    assert tb["pccc_read"](c, "N7:0", 3)["value"] == [0, 0x1010, 22]
    tb["pccc_write"](c, "N7:5", 4112)
    assert tb["pccc_read"](c, "N7:5")["value"] == 4112
    assert tb["pccc_read"](c, "F8:0")["value"] == pytest.approx(1.5)
    assert tb["df1_echo"](c, "hi\x10there")["ok"]
    d = tb["pccc_diagnostic_status"](c)
    assert any("1763" in t for t in d["text"])


def test_df1_retries_on_nak(env):
    tb, attach = env
    c = attach(FakeDf1Slave(nak_first=2))
    tb["df1_configure"](c, ack_timeout=0.2)
    r = tb["df1_echo"](c)
    assert r["ok"] and r["stats"]["naks_received"] == 2 and r["stats"]["retransmits"] == 2


def test_df1_gives_up_after_naks(env):
    tb, attach = env
    c = attach(FakeDf1Slave(nak_first=10))
    tb["df1_configure"](c, ack_timeout=0.2, retries=2)
    with pytest.raises(ToolFailure, match="NAKed the command 3 times.*CRC vs BCC"):
        tb["pccc_read"](c, "N7:0")


def test_df1_enq_when_ack_lost(env):
    tb, attach = env
    slave = FakeDf1Slave(drop_first_ack=True)
    c = attach(slave)
    tb["df1_configure"](c, ack_timeout=0.15)
    r = tb["df1_echo"](c)
    assert r["ok"] and slave.enqs == 1


def test_df1_bad_reply_check_is_naked_and_resent(env):
    tb, attach = env
    c = attach(FakeDf1Slave(corrupt_first_reply=True))
    r = tb["df1_echo"](c)
    assert r["ok"] and r["stats"]["bad_checks"] == 1 and r["stats"]["naks_sent"] == 1


def test_df1_duplicate_reply_ignored(env):
    tb, attach = env
    c = attach(FakeDf1Slave(duplicate_reply=True))
    assert tb["pccc_read"](c, "N7:1")["value"] == 11
    assert tb["pccc_read"](c, "N7:2")["value"] == 22


def test_df1_bcc_mode(env):
    tb, attach = env
    c = attach(FakeDf1Slave(checksum="bcc"))
    cfg = tb["df1_configure"](c, checksum="bcc")
    assert cfg["settings"]["checksum"] == "bcc"
    assert tb["pccc_read"](c, "N7:3")["value"] == 33


def test_df1_checksum_mismatch_reports_nak(env):
    tb, attach = env
    c = attach(FakeDf1Slave(checksum="bcc"))
    tb["df1_configure"](c, checksum="crc", ack_timeout=0.15, retries=1)
    with pytest.raises(ToolFailure, match="NAKed|no ACK"):
        tb["pccc_read"](c, "N7:3")


def test_df1_half_duplex_master(env):
    tb, attach = env
    c = attach(FakeDf1Slave(duplex="half", station=5, checksum="bcc"))
    tb["df1_configure"](c, duplex="half", checksum="bcc", dst=5, ack_timeout=0.2)
    assert tb["pccc_read"](c, "N7:4")["value"] == 44
    tb["pccc_write"](c, "B3:0/7", True)
    assert tb["pccc_read"](c, "B3:0/7")["value"] is True
    with pytest.raises(ToolFailure, match="station 6 did not ACK"):
        tb["df1_configure"](c, duplex="half", checksum="bcc", dst=6, ack_timeout=0.1, retries=1)
        tb["pccc_read"](c, "N7:4")


class Silent(Transport):
    kind = "serial"

    def __init__(self):
        self._open = False

    def open(self):
        self._open = True

    def close(self):
        self._open = False

    @property
    def is_open(self):
        return self._open

    def write(self, data, **meta):
        pass

    def read(self, timeout):
        import time

        time.sleep(timeout)
        return []

    def describe(self):
        return {"kind": "serial", "port": "silent"}


def test_df1_no_answer_explains(env):
    tb, attach = env
    c = attach(Silent())
    tb["df1_configure"](c, ack_timeout=0.05, retries=1)
    with pytest.raises(ToolFailure, match="no ACK.*null modem"):
        tb["df1_echo"](c)


def test_df1_over_pyserial_loop_shows_own_frame(env):
    """On loop:// our own command comes back: the master must not mistake it for a reply."""
    tb, _attach = env
    c = tb["open_serial"]("loop://", 19200)["connection"]
    tb["df1_configure"](c, ack_timeout=0.05, retries=1, reply_timeout=0.2)
    with pytest.raises(ToolFailure, match="no ACK|no reply|no response"):
        tb["pccc_read"](c, "N7:0")
