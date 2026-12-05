"""In-process fakes for the SCADA / building automation tests. Nothing leaves 127.0.0.1 and
nothing is broadcast.

FakeDnp3Outstation  DNP3 outstation logic (stream in -> stream out), used over TCP and serial
FakeIec104Server    IEC 104 controlled station logic
Fake101Line         IEC 101 / 103 unbalanced outstation as a serial Transport
FakeBacnetDevice    BACnet/IP device answering Who-Is, ReadProperty(-Multiple), WriteProperty
FakeSnmpAgent       SNMP v1/v2c agent with a small MIB
FakeKnxInterface    KNXnet/IP interface answering SEARCH and DESCRIPTION requests
TcpServer/UdpServer threads that wrap a handler on an ephemeral 127.0.0.1 port
StreamTransport     a serial-like Transport whose far end is a handler (optional RS-485 echo)

The fakes are written from the same reading of the specs as the client code, so by themselves
they prove the client is self-consistent; byte-level checks against published frames are in
the test files.
"""

from __future__ import annotations

import socket
import struct
import threading
import time
from collections import deque
from typing import Any, Callable

from wirepilot.connection import Connection
from wirepilot.protocols import bacnet, dnp3, iec101, iec104, knx, snmp
from wirepilot.transports.base import Frame, Transport
from wirepilot.transports.net import UdpTransport

# --------------------------------------------------------------------------- generic plumbing


class TcpServer:
    """One-client-at-a-time TCP server. handler.feed(bytes) -> bytes; handler.pending() -> bytes
    is polled for spontaneous output."""

    def __init__(self, handler: Any):
        self.handler = handler
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                c, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            c.settimeout(0.02)
            with c:
                while not self._stop.is_set():
                    try:
                        data = c.recv(4096)
                        if not data:
                            break
                        out = self.handler.feed(data)
                    except socket.timeout:
                        out = b""
                    except OSError:
                        break
                    out += self.handler.pending() if hasattr(self.handler, "pending") else b""
                    if out:
                        try:
                            c.sendall(out)
                        except OSError:
                            break

    def close(self) -> None:
        self._stop.set()
        self.thread.join(timeout=2)
        self.sock.close()


class UdpServer:
    """handler(data, addr) -> list[bytes] (replies to addr)."""

    def __init__(self, handler: Callable[[bytes, tuple], list[bytes]]):
        self.handler = handler
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.05)
        self.port = self.sock.getsockname()[1]
        self.received: list[bytes] = []
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
            except (socket.timeout, ConnectionResetError, OSError):
                continue
            self.received.append(data)
            for r in self.handler(data, addr):
                self.sock.sendto(r, addr)

    def close(self) -> None:
        self._stop.set()
        self.thread.join(timeout=2)
        self.sock.close()


class LoopbackUdp(UdpTransport):
    """UdpTransport bound to 127.0.0.1 instead of all interfaces (tests never bind 0.0.0.0)."""

    def open(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.setblocking(False)


def open_loopback_udp(manager: Any, port: int) -> str:
    c = Connection(f"udpt{port}", LoopbackUdp("127.0.0.1", port))
    c.start()
    manager._conns[c.id] = c
    return c.id


def add_connection(manager: Any, cid: str, transport: Transport) -> str:
    c = Connection(cid, transport)
    c.start()
    manager._conns[cid] = c
    return cid


class StreamTransport(Transport):
    """Serial-like transport whose far end is handler.feed(bytes) -> bytes. echo=True returns
    every write first, like a 2-wire RS-485 adapter without echo suppression."""

    kind = "serial"

    def __init__(self, handler: Any, echo: bool = False, baudrate: int = 9600):
        self.handler = handler
        self.echo = echo
        self.settings = {"baudrate": baudrate}
        self._rx: deque[bytes] = deque()
        self._open = False
        self._lock = threading.Lock()

    def open(self) -> None:
        self._open = True

    def close(self) -> None:
        self._open = False

    @property
    def is_open(self) -> bool:
        return self._open

    def write(self, data: bytes, **meta: Any) -> None:
        reply = self.handler.feed(bytes(data))
        with self._lock:
            if self.echo:
                self._rx.append(bytes(data))
            if reply:
                self._rx.append(reply)

    def push(self, data: bytes) -> None:
        with self._lock:
            self._rx.append(data)

    def read(self, timeout: float) -> list[Frame]:
        deadline = time.monotonic() + timeout
        while True:
            with self._lock:
                if self._rx:
                    out = [Frame(self._rx.popleft())]
                    return out
            if time.monotonic() >= deadline:
                return []
            time.sleep(0.002)

    def describe(self) -> dict[str, Any]:
        return {"kind": self.kind, "port": "fake", **self.settings}


# --------------------------------------------------------------------------- DNP3


class FakeDnp3Outstation:
    def __init__(self, address: int = 10, big: bool = False, multi_fragment: bool = False):
        self.address = address
        self.big = big
        self.multi_fragment = multi_fragment
        self._buf = bytearray()
        self._reasm = dnp3.Reassembler()
        self._tseq = 0
        self._useq = 0
        self.binaries = [True, False, True]
        self.analogs = [1234, -56]
        self.outputs = {0: False, 1: False}
        self.selected: bytes | None = None
        self.confirms: list[dict] = []
        self.requests: list[dict] = []
        self.writes: list[dict] = []
        self.unsolicited_enabled = False
        self._pending = bytearray()
        self.restart = True
        self.need_time = True

    # ---- link/transport
    def _send(self, apdu: bytes, dest: int) -> bytes:
        segs, self._tseq = dnp3.transport_segments(apdu, self._tseq)
        return b"".join(dnp3.link_frame(dnp3.PRM | 4, dest, self.address, s) for s in segs)

    def feed(self, data: bytes) -> bytes:
        self._buf += data
        frames, _ = dnp3.extract_link_frames(self._buf)
        out = b""
        for lf in frames:
            if lf.dest != self.address:
                continue
            if lf.prm and lf.func == 9:
                out += dnp3.link_frame(11, lf.src, self.address)
            elif lf.prm and lf.func == 0:
                out += dnp3.link_frame(0, lf.src, self.address)
            elif lf.prm and lf.func in (3, 4):
                if lf.func == 3:
                    out += dnp3.link_frame(0, lf.src, self.address)
                frag = self._reasm.feed(lf.src, lf.user)
                if frag:
                    out += self._app(frag, lf.src)
        return out

    def pending(self) -> bytes:
        out = bytes(self._pending)
        self._pending.clear()
        return out

    def push_unsolicited(self, master: int = 1) -> None:
        objs = dnp3.object_header(2, 1, 0x17, bytes([1, 1])) + bytes([0x81])  # index 1 ON, ONLINE
        apdu = bytes([0xF0 | self._useq, 130]) + self._iin() + objs
        self._useq = (self._useq + 1) & 0x0F
        self._pending += self._send(apdu, master)

    def _iin(self) -> bytes:
        b1 = 0x02 | (0x80 if self.restart else 0) | (0x10 if self.need_time else 0)
        return bytes([b1, 0])

    def _resp(self, seq: int, objs: bytes, dest: int, fir: bool = True, fin: bool = True, con: bool = False, iin2: int = 0) -> bytes:
        ac = (0x80 if fir else 0) | (0x40 if fin else 0) | (0x20 if con else 0) | (seq & 0x0F)
        iin = self._iin()
        return self._send(bytes([ac, 129, iin[0], iin[1] | iin2]) + objs, dest)

    def _class0(self) -> bytes:
        bi = dnp3.object_header(1, 2, 0x00, bytes([0, len(self.binaries) - 1])) + bytes(0x81 if b else 0x01 for b in self.binaries)
        n_ai = 120 if self.big else len(self.analogs)
        vals = self.analogs + list(range(n_ai - len(self.analogs)))
        ai = dnp3.object_header(30, 1, 0x00, bytes([0, n_ai - 1])) + b"".join(b"\x01" + struct.pack("<i", v) for v in vals)
        fl = dnp3.object_header(30, 5, 0x01, struct.pack("<HH", 300, 300)) + b"\x01" + struct.pack("<f", 50.25)
        cnt = dnp3.object_header(20, 1, 0x00, bytes([0, 0])) + b"\x01" + struct.pack("<I", 987654)
        bo = dnp3.object_header(10, 2, 0x00, bytes([0, 1])) + bytes(0x81 if self.outputs[i] else 0x01 for i in (0, 1))
        ao = dnp3.object_header(40, 1, 0x00, bytes([0, 0])) + b"\x01" + struct.pack("<i", 42)
        return bi + ai + fl + cnt + bo + ao

    def _class1(self) -> bytes:
        t = (1_700_000_000_000).to_bytes(6, "little")
        return dnp3.object_header(2, 2, 0x17, bytes([1, 2])) + bytes([0x81]) + t + dnp3.object_header(32, 7, 0x28, struct.pack("<HH", 1, 300)) + b"\x01" + struct.pack("<f", 49.5) + t

    def _app(self, frag: bytes, src: int) -> bytes:
        p = dnp3.parse_apdu(frag)
        self.requests.append(p)
        seq, fc = p["seq"], p["fc"]
        if fc == 0:
            self.confirms.append(p)
            return b""
        if fc == 1:
            objs = b""
            for o in p["objects"]:
                if o["group"] == 60 and o["variation"] == 1:
                    objs += self._class0()
                elif o["group"] == 60 and o["variation"] == 2:
                    objs += self._class1()
                elif o["group"] == 30:
                    objs += dnp3.object_header(30, 1, 0x00, bytes([0, 1])) + b"".join(b"\x01" + struct.pack("<i", v) for v in self.analogs)
                elif o["group"] == 99:
                    return self._resp(seq, b"", src, iin2=0x02)  # OBJECT_UNKNOWN
            if self.multi_fragment:
                half = len(objs) // 2
                # split at an object header boundary: class 0 first part = binaries+analogs
                cut = objs.find(bytes([30, 5, 0x01]))
                cut = cut if cut > 0 else half
                return self._resp(seq, objs[:cut], src, fin=False, con=True) + self._resp((seq + 1) & 0x0F, objs[cut:], src, fir=False, con=True)
            return self._resp(seq, objs, src)
        if fc in (3, 4, 5):
            body = frag[2:]
            hdr = dnp3.parse_objects(body)
            status = 0
            pts = hdr["objects"][0]["points"] if hdr["objects"] else []
            if pts and pts[0]["index"] == 99:
                status = 4
            if fc == 4 and self.selected != body:
                status = 2
            if fc == 3 and status == 0:
                self.selected = body
            if fc in (4, 5) and status == 0 and hdr["objects"][0]["group"] == 12:
                code = int(pts[0]["control_code"], 16)
                self.outputs[pts[0]["index"]] = (code & 0x0F) in (1, 3)
                self.selected = None
            echoed = bytearray(body)
            echoed[-1] = status  # status is the last byte of a single CROB/AO object
            return self._resp(seq, bytes(echoed), src)
        if fc in (20, 21):
            self.unsolicited_enabled = fc == 20
            return self._resp(seq, b"", src)
        if fc == 2:
            self.writes.append(p)
            for o in p["objects"]:
                if o["group"] == 80:
                    self.restart = False
                if o["group"] == 50:
                    self.need_time = False
            return self._resp(seq, b"", src)
        if fc == 24:
            return self._resp(seq, b"", src)
        if fc == 23:
            return self._resp(seq, dnp3.object_header(52, 2, 0x07, b"\x01") + struct.pack("<H", 5), src)
        return self._resp(seq, b"", src, iin2=0x01)


# --------------------------------------------------------------------------- IEC 104


class FakeIec104Server:
    def __init__(self, ca: int = 1):
        self.ca = ca
        self._buf = bytearray()
        self.vs = 0
        self.vr = 0
        self.started = False
        self.s_frames: list[int] = []
        self.received: list[dict] = []
        self.client_nr: list[int] = []
        self._pending = bytearray()

    def pending(self) -> bytes:
        out = bytes(self._pending)
        self._pending.clear()
        return out

    def _i(self, asdu: bytes) -> bytes:
        f = iec104.apci_i(self.vs, self.vr, asdu)
        self.vs = (self.vs + 1) & 0x7FFF
        return f

    def spontaneous(self) -> None:
        self._pending += self._i(iec104.build_asdu(1, 3, self.ca, [(500, b"\x01")]))

    def feed(self, data: bytes) -> bytes:
        self._buf += data
        frames, _ = iec104.split_apdus(self._buf)
        out = b""
        for f in frames:
            p = iec104.parse_apdu(f)
            if p["format"] == "U":
                if p["function"] == "STARTDT act":
                    self.started = True
                    out += iec104.apci_u("STARTDT con")
                elif p["function"] == "STOPDT act":
                    self.started = False
                    out += iec104.apci_u("STOPDT con")
                elif p["function"] == "TESTFR act":
                    out += iec104.apci_u("TESTFR con")
            elif p["format"] == "S":
                self.s_frames.append(p["nr"])
            else:
                self.vr = (p["ns"] + 1) & 0x7FFF
                self.client_nr.append(p["nr"])
                a = p["asdu"]
                self.received.append(a)
                out += self._handle(a)
        return out

    def _handle(self, a: dict) -> bytes:
        tid, ca = a["type_id"], a["common_address"]
        o = a["objects"][0] if a["objects"] else {"ioa": 0}
        if ca != self.ca:
            return self._i(iec104.build_asdu(tid, 46, ca, [(0, b"\x14")], negative=True))
        if tid == 100:
            t = bytes([0x10, 0x27, 30, 12, 5, 6, 24])  # 10.000 s, 12:30, 5 June 2024
            return (
                self._i(iec104.build_asdu(100, 7, ca, [(0, b"\x14")]))
                + self._i(iec104.build_asdu(1, 20, ca, [(100, b"\x01"), (101, b"\x80")]))
                + self._i(iec104.build_asdu(13, 20, ca, [(2000, struct.pack("<f", 230.5) + b"\x00")]))
                + self._i(iec104.build_asdu(30, 20, ca, [(102, b"\x00" + t)]))
                + self._i(iec104.build_asdu(3, 20, ca, [(300, b"\x01"), (301, b"\x02")], sq=True))
                + self._i(iec104.build_asdu(11, 20, ca, [(400, struct.pack("<h", -12) + b"\x40")]))
                + self._i(iec104.build_asdu(100, 10, ca, [(0, b"\x14")]))
            )
        if tid == 101:
            return (
                self._i(iec104.build_asdu(101, 7, ca, [(0, b"\x05")]))
                + self._i(iec104.build_asdu(15, 37, ca, [(700, struct.pack("<i", 123456) + b"\x03")]))
                + self._i(iec104.build_asdu(101, 10, ca, [(0, b"\x05")]))
            )
        if tid in (45, 46, 50):
            kind = {45: "single", 46: "double", 50: "setpoint_float"}[tid]
            _, raw = iec104.command_element(kind, o["value"], o["select"], o.get("qualifier", 0))
            if o["ioa"] == 999:
                return self._i(iec104.build_asdu(tid, 47, ca, [(o["ioa"], raw)], negative=True))
            out = self._i(iec104.build_asdu(tid, 7, ca, [(o["ioa"], raw)]))
            if not o.get("select"):
                out += self._i(iec104.build_asdu(tid, 10, ca, [(o["ioa"], raw)]))
            return out
        if tid == 103:
            return self._i(iec104.build_asdu(103, 7, ca, [(0, iec104.cp56_encode())]))
        return self._i(iec104.build_asdu(tid, 44, ca, [(0, b"")], negative=True))


# --------------------------------------------------------------------------- IEC 101 / 103


class Fake101Outstation:
    """Unbalanced FT1.2 outstation, link address 1 byte, COT 1, CA 1, IOA 2 (profile 101), or 103."""

    def __init__(self, address: int = 3, profile: str = "101"):
        self.address = address
        self.profile = profile
        self.class1: deque[bytes] = deque()
        self.class2: deque[bytes] = deque()
        self.fcbs: list[int] = []
        self.reset = False
        self._buf = bytearray()
        if profile == "101":
            self.class1.append(iec104.build_asdu(70, 4, address, [(0, b"\x00")], cot_size=1, ca_size=1, ioa_size=2))
        else:
            ident = bytes([2]) + b"RELAY-01" + b"\x01\x02\x03\x04"
            self.class1.append(bytes([5, 0x81, 4, address, 128, 3]) + ident)

    def _fixed(self, fc: int) -> bytes:
        c = fc | (iec101.ACD if self.class1 else 0)
        return iec101.fixed_frame(c, self.address, 1)

    def _var(self, asdu: bytes) -> bytes:
        c = 8 | (iec101.ACD if self.class1 else 0)
        return iec101.variable_frame(c, self.address, asdu, 1)

    def feed(self, data: bytes) -> bytes:
        self._buf += data
        frames, _ = iec101.split_frames(self._buf, 1)
        out = b""
        for f in frames:
            p = iec101.parse_frame(f, 1)
            if p.get("address") != self.address:
                continue
            fc = p["function_code"]
            if "fcb" in p:
                self.fcbs.append(p["fcb"])
            if fc == 9:
                out += self._fixed(11)
            elif fc in (0, 7):
                self.reset = True
                out += self._fixed(0)
            elif fc == 3:
                self._user_data(p["asdu"])
                out += self._fixed(0)
            elif fc == 10:
                out += self._var(self.class1.popleft()) if self.class1 else self._fixed(9)
            elif fc == 11:
                if self.class2:
                    out += self._var(self.class2.popleft())
                else:
                    out += self._fixed(9)
        return out

    def _user_data(self, asdu: bytes) -> None:
        kw = {"cot_size": 1, "ca_size": 1, "ioa_size": 2}
        if self.profile == "103":
            if asdu[0] == 7:
                scn = asdu[6]
                self.class1.append(bytes([1, 0x81, 9, self.address, 160, 16, 0x02]) + bytes([0x10, 0x27, 30, 12]) + bytes([scn]))
                self.class1.append(bytes([9, 0x02, 9, self.address, 160, 148]) + struct.pack("<HH", (2048 << 3), (4095 << 3) | 1))
                self.class1.append(bytes([8, 0x81, 10, self.address, 255, 0, scn]))
            return
        a = iec104.parse_asdu(asdu, **kw)
        if a["type_id"] == 100:
            self.class1.append(iec104.build_asdu(100, 7, self.address, [(0, b"\x14")], **kw))
            self.class1.append(iec104.build_asdu(1, 20, self.address, [(1, b"\x01"), (2, b"\x00")], **kw))
            self.class1.append(iec104.build_asdu(11, 20, self.address, [(10, struct.pack("<h", 777) + b"\x00")], **kw))
            self.class1.append(iec104.build_asdu(100, 10, self.address, [(0, b"\x14")], **kw))
        elif a["type_id"] in (45, 46):
            o = a["objects"][0]
            self.class1.append(iec104.build_asdu(a["type_id"], 7, self.address, [(o["ioa"], asdu[-1:])], **kw))
        elif a["type_id"] == 103:
            self.class1.append(iec104.build_asdu(103, 7, self.address, [(0, asdu[-7:])], **kw))


# --------------------------------------------------------------------------- BACnet/IP


class FakeBacnetDevice:
    def __init__(self, instance: int = 1234, segment_abort: bool = False):
        self.instance = instance
        self.segment_abort = segment_abort
        self.objects = [(8, instance), (0, 1), (2, 2), (4, 3)]
        self.props: dict[tuple[int, int, int], bytes] = {
            (8, instance, 77): bacnet.app_encode("Boiler Plant", "character-string"),
            (8, instance, 121): bacnet.app_encode("Fake Controls", "character-string"),
            (8, instance, 120): bacnet.app_encode(999, "unsigned"),
            (8, instance, 70): bacnet.app_encode("FC-100", "character-string"),
            (8, instance, 44): bacnet.app_encode("1.2.3", "character-string"),
            (8, instance, 112): bacnet.app_encode(0, "enumerated"),
            (8, instance, 107): bacnet.app_encode(3, "enumerated"),
            (0, 1, 85): bacnet.app_encode(21.5, "real"),
            (0, 1, 77): bacnet.app_encode("Room Temp", "character-string"),
            (0, 1, 117): bacnet.app_encode(62, "enumerated"),
            (0, 1, 111): bacnet.app_encode([False, True, False, False], "bit-string"),
            (2, 2, 85): bacnet.app_encode(20.0, "real"),
            (2, 2, 77): bacnet.app_encode("Setpoint", "character-string"),
            (4, 3, 85): bacnet.app_encode(0, "enumerated"),
            (4, 3, 77): bacnet.app_encode("Pump", "character-string"),
        }
        self.writes: list[dict] = []

    def _reply(self, apdu: bytes) -> bytes:
        return bacnet.bvlc(bacnet.npdu(False) + apdu)

    def handle(self, data: bytes, addr: tuple) -> list[bytes]:
        p = bacnet.parse_packet(data)
        a = p.get("apdu", {})
        if a.get("service") == "who-Is":
            lo, hi = a.get("low", 0), a.get("high", 0x3FFFFF)
            if lo <= self.instance <= hi:
                body = bacnet._tag(bacnet.OBJECTID, False, 4) + struct.pack(">I", bacnet.objid_value(8, self.instance))
                body += bacnet.app_encode(1476, "unsigned") + bacnet.app_encode(3, "enumerated") + bacnet.app_encode(999, "unsigned")
                return [self._reply(bytes([0x10, 0x00]) + body)]
            return []
        if a.get("type") != "confirmed-request":
            return []
        inv, svc = a["invoke_id"], a["service_id"]
        _, j = bacnet.parse_npdu(data, 4)
        body = data[j + 4 :]  # skip the 4 confirmed-request header bytes
        if svc == 12:
            return [self._read_property(inv, body)]
        if svc == 14:
            return [self._rpm(inv, body)]
        if svc == 15:
            vals, _ = bacnet.decode_values(body)
            oid = bacnet.decode_objid(bytes.fromhex(vals[0]["raw"]))
            prop = vals[1]["unsigned"]
            value = next(v["values"] for v in vals if isinstance(v, dict) and v.get("context") == 3)
            prio = next((v["unsigned"] for v in vals if isinstance(v, dict) and v.get("context") == 4 and "raw" in v), None)
            if (oid["type_id"], oid["instance"]) not in self.objects:
                return [self._error(inv, 15, 1, 31)]
            if oid["type_id"] == 0 and prop == 85:
                return [self._error(inv, 15, 2, 40)]
            self.writes.append({"object": oid["id"], "property": prop, "value": value, "priority": prio})
            return [self._reply(bytes([0x20, inv, 15]))]
        return [self._reply(bytes([0x60, inv, 9]))]

    def _error(self, inv: int, svc: int, cls: int, code: int) -> bytes:
        return self._reply(bytes([0x50, inv, svc]) + bacnet.app_encode(cls, "enumerated") + bacnet.app_encode(code, "enumerated"))

    def _value(self, ot: int, inst: int, prop: int, idx: int | None) -> bytes | None:
        if prop == 76 and ot == 8:
            if idx is None:
                return b"".join(bacnet.app_encode(f"{bacnet.object_name(t)}:{i}", "object-identifier") for t, i in self.objects)
            if idx == 0:
                return bacnet.app_encode(len(self.objects), "unsigned")
            t, i = self.objects[idx - 1]
            return bacnet.app_encode(f"{bacnet.object_name(t)}:{i}", "object-identifier")
        return self.props.get((ot, inst, prop))

    def _read_property(self, inv: int, body: bytes) -> bytes:
        vals, _ = bacnet.decode_values(body)
        oid = bacnet.decode_objid(bytes.fromhex(vals[0]["raw"]))
        prop = vals[1]["unsigned"]
        idx = vals[2]["unsigned"] if len(vals) > 2 else None
        ot, inst = oid["type_id"], oid["instance"]
        if (ot, inst) not in self.objects:
            return self._error(inv, 12, 1, 31)
        if prop == 76 and idx is None and self.segment_abort:
            return self._reply(bytes([0x71, inv, 4]))
        v = self._value(ot, inst, prop, idx)
        if v is None:
            return self._error(inv, 12, 2, 32)
        ack = bacnet.ctx_objid(0, ot, inst) + bacnet.ctx_enumerated(1, prop)
        if idx is not None:
            ack += bacnet.ctx_unsigned(2, idx)
        ack += bacnet.opening(3) + v + bacnet.closing(3)
        return self._reply(bytes([0x30, inv, 12]) + ack)

    def _rpm(self, inv: int, body: bytes) -> bytes:
        i = 0
        out = b""
        while i < len(body):
            tag, i = bacnet.read_tag(body, i)
            oid = bacnet.decode_objid(tag.data)
            tag, i = bacnet.read_tag(body, i)  # open 1
            out += bacnet.ctx_objid(0, oid["type_id"], oid["instance"]) + bacnet.opening(1)
            while True:
                tag, i = bacnet.read_tag(body, i)
                if tag.kind == "close":
                    break
                prop = bacnet.decode_unsigned(tag.data)
                out += bacnet.ctx_enumerated(2, prop)
                v = self._value(oid["type_id"], oid["instance"], prop, None)
                if v is None:
                    out += bacnet.opening(5) + bacnet.app_encode(2, "enumerated") + bacnet.app_encode(32, "enumerated") + bacnet.closing(5)
                else:
                    out += bacnet.opening(4) + v + bacnet.closing(4)
            out += bacnet.closing(1)
        return self._reply(bytes([0x30, inv, 14]) + out)


# --------------------------------------------------------------------------- SNMP


class FakeSnmpAgent:
    def __init__(self, community: str = "public", write_community: str = "private"):
        self.community = community
        self.write_community = write_community
        self.mib: dict[tuple[int, ...], bytes] = {}
        S = snmp
        self._set("1.3.6.1.2.1.1.1.0", S.tlv(S.OCTET_STRING, b"Fake UPS Network Card"))
        self._set("1.3.6.1.2.1.1.2.0", S.enc_oid("1.3.6.1.4.1.318.1.3.27"))
        self._set("1.3.6.1.2.1.1.3.0", S.enc_uint(8640123, S.TIMETICKS))
        self._set("1.3.6.1.2.1.1.4.0", S.tlv(S.OCTET_STRING, b"ops"))
        self._set("1.3.6.1.2.1.1.5.0", S.tlv(S.OCTET_STRING, b"ups-01"))
        self._set("1.3.6.1.2.1.1.6.0", S.tlv(S.OCTET_STRING, b"Plant room"))
        self._set("1.3.6.1.2.1.2.1.0", S.enc_int(2))
        for i in (1, 2):
            self._set(f"1.3.6.1.2.1.2.2.1.1.{i}", S.enc_int(i))
            self._set(f"1.3.6.1.2.1.2.2.1.2.{i}", S.tlv(S.OCTET_STRING, f"eth{i}".encode()))
            self._set(f"1.3.6.1.2.1.2.2.1.8.{i}", S.enc_int(1 if i == 1 else 2))
            self._set(f"1.3.6.1.2.1.2.2.1.14.{i}", S.enc_uint(i * 3, S.COUNTER32))
        self._set("1.3.6.1.2.1.33.1.1.1.0", S.tlv(S.OCTET_STRING, b"APC"))
        self._set("1.3.6.1.2.1.33.1.2.1.0", S.enc_int(2))
        self._set("1.3.6.1.2.1.33.1.2.4.0", S.enc_int(97))
        self._set("1.3.6.1.2.1.33.1.4.1.0", S.enc_int(3))
        self.sets: list[tuple[str, bytes]] = []

    def _set(self, oid: str, v: bytes) -> None:
        self.mib[tuple(int(x) for x in oid.split("."))] = v

    def _next(self, oid: tuple[int, ...]) -> tuple[tuple[int, ...], bytes] | None:
        for k in sorted(self.mib):
            if k > oid:
                return k, self.mib[k]
        return None

    def handle(self, data: bytes, addr: tuple) -> list[bytes]:
        S = snmp
        _, body, _ = S.read_tlv(data, 0)
        _, ver, i = S.read_tlv(body, 0)
        _, comm, i = S.read_tlv(body, i)
        tag, pdu, _ = S.read_tlv(body, i)
        comm_s = comm.decode()
        if comm_s not in (self.community, self.write_community) or (tag == S.SET and comm_s != self.write_community):
            return []  # agents stay silent on a bad community
        j = 0
        _, rid, j = S.read_tlv(pdu, j)
        _, a, j = S.read_tlv(pdu, j)
        _, b, j = S.read_tlv(pdu, j)
        _, vbl, _ = S.read_tlv(pdu, j)
        reqs = []
        k = 0
        while k < len(vbl):
            _, vb, k = S.read_tlv(vbl, k)
            _, ob, m = S.read_tlv(vb, 0)
            vt, vv, _ = S.read_tlv(vb, m)
            reqs.append((tuple(int(x) for x in S.dec_oid(ob).split(".")), vb[m:]))
        out_vbs = []
        err = 0
        v1 = ver == b"\x00"
        if tag == S.GET:
            for o, _ in reqs:
                if o in self.mib:
                    out_vbs.append((o, self.mib[o]))
                elif v1:
                    err = 2
                    out_vbs.append((o, S.tlv(S.NULL, b"")))
                else:
                    out_vbs.append((o, bytes([S.NO_SUCH_OBJECT, 0])))
        elif tag == S.GETNEXT:
            for o, _ in reqs:
                n = self._next(o)
                if n:
                    out_vbs.append(n)
                elif v1:
                    err = 2
                    out_vbs.append((o, S.tlv(S.NULL, b"")))
                else:
                    out_vbs.append((o, bytes([S.END_OF_MIB_VIEW, 0])))
        elif tag == S.GETBULK:
            reps = int.from_bytes(b, "big")
            for o, _ in reqs:
                cur = o
                for _ in range(reps):
                    n = self._next(cur)
                    if not n:
                        out_vbs.append((cur, bytes([S.END_OF_MIB_VIEW, 0])))
                        break
                    out_vbs.append(n)
                    cur = n[0]
        elif tag == S.SET:
            for o, v in reqs:
                if o not in self.mib:
                    err = 17
                    out_vbs.append((o, v))
                    continue
                self.mib[o] = v
                self.sets.append((".".join(map(str, o)), v))
                out_vbs.append((o, v))
        vb_bytes = b"".join(S.tlv(S.SEQUENCE, S.enc_oid(list(o)) + v) for o, v in out_vbs)
        idx = 1 if err else 0
        resp = S.tlv(S.RESPONSE, S.tlv(S.INTEGER, rid) + S.enc_int(err) + S.enc_int(idx) + S.tlv(S.SEQUENCE, vb_bytes))
        return [S.tlv(S.SEQUENCE, S.tlv(S.INTEGER, ver) + S.tlv(S.OCTET_STRING, comm) + resp)]


# --------------------------------------------------------------------------- KNXnet/IP


class FakeKnxInterface:
    def __init__(self) -> None:
        name = b"Fake KNX IP Router".ljust(30, b"\x00")
        dev = bytes([0x36, 0x01, 0x02, 0x00]) + struct.pack(">HH", 0x1101, 0) + bytes.fromhex("00fa12345678") + socket.inet_aton("224.0.23.12") + bytes.fromhex("0024de010203") + name
        fam = bytes([0x0A, 0x02, 0x02, 0x01, 0x03, 0x01, 0x04, 0x01, 0x05, 0x01])
        self.dibs = dev + fam
        self.requests: list[dict] = []

    def handle(self, data: bytes, addr: tuple) -> list[bytes]:
        service = struct.unpack(">H", data[2:4])[0]
        ip = socket.inet_ntoa(data[8:12])
        port = struct.unpack(">H", data[12:14])[0]
        self.requests.append({"service": service, "hpai": f"{ip}:{port}"})
        if service == 0x0201:
            return [knx.frame(0x0202, knx.hpai("127.0.0.1", 3671) + self.dibs)]
        if service == 0x0203:
            return [knx.frame(0x0204, self.dibs)]
        return []
