"""In-process fakes for the Rockwell tests (no hardware, no network beyond 127.0.0.1):

FakeSlc        a MicroLogix/SLC data table answering PCCC command packets
FakeEnipServer a threading TCP server on 127.0.0.1 that speaks EtherNet/IP encapsulation and
               enough CIP to stand in for a 1756-EN2T + Logix CPU (or a CompactLogix/Micro800,
               or a MicroLogix/SLC 5/05 via Execute PCCC, or a PowerFlex drive's parameter object)
FakeDf1Slave   a Transport that behaves like a DF1 processor on a serial line

The fakes are written from the same understanding of the specs as the client code, so on their
own they only prove the client is self-consistent; the byte-level checks against published
sequences are in test_rockwell.py.
"""

from __future__ import annotations

import socket
import struct
import threading
import time
from collections import deque

from wirepilot.protocols import df1
from wirepilot.transports.base import Frame, Transport

# --------------------------------------------------------------------------- PCCC data table


def _f(b: bytes, i: int) -> tuple[int, int]:
    if b[i] == 0xFF:
        return struct.unpack("<H", b[i + 1 : i + 3])[0], i + 3
    return b[i], i + 1


def _swap(b: bytes) -> bytes:
    return b"".join(b[i + 1 : i + 2] + b[i : i + 1] for i in range(0, len(b), 2))


class FakeSlc:
    SIZES = {0x89: 2, 0x8A: 4, 0x85: 2, 0x86: 6, 0x87: 6, 0x88: 6, 0x84: 2, 0x8D: 84, 0x91: 4, 0x8B: 2, 0x8C: 2, 0x8E: 2}

    def __init__(self):
        self.files: dict[int, tuple[int, bytearray]] = {
            0: (0x8B, bytearray(8)),
            1: (0x8C, bytearray(struct.pack("<4H", 0x0005, 0, 0, 0))),
            2: (0x84, bytearray(struct.pack("<8H", 0, 0x1234, 0, 0, 0, 0, 0, 0))),
            3: (0x85, bytearray(struct.pack("<4H", 0x0021, 0, 0, 0))),
            4: (0x86, bytearray(struct.pack("<Hhh", 0xC000, 100, 42) + struct.pack("<Hhh", 0x2000, 50, 50))),
            7: (0x89, bytearray(b"".join(struct.pack("<h", i * 11) for i in range(200)))),
            8: (0x8A, bytearray(struct.pack("<3f", 1.5, -2.25, 100.0))),
            9: (0x8D, bytearray(struct.pack("<H", 5) + _swap(b"HELLO".ljust(82, b"\x00")))),
            10: (0x91, bytearray(struct.pack("<2i", 70000, -5))),
        }
        self.mode_program = False
        self.log: list[bytes] = []

    def process(self, pkt: bytes) -> bytes:
        """pkt = CMD STS TNS(2) FNC data -> reply CMD|0x40 STS TNS [EXT] data."""
        self.log.append(pkt)
        cmd, tns, fnc, d = pkt[0], pkt[2:4], pkt[4] if len(pkt) > 4 else None, pkt[5:]

        def ok(data: bytes = b"") -> bytes:
            return bytes([cmd | 0x40, 0]) + tns + data

        def err(ext: int) -> bytes:
            return bytes([cmd | 0x40, 0xF0]) + tns + bytes([ext])

        if cmd == 0x06 and fnc == 0x00:
            return ok(d)
        if cmd == 0x06 and fnc == 0x03:
            # Invented reply body for the test: a few status bytes and an ASCII catalog number.
            return ok(bytes([0x00, 0xEE, 0x89, 0x1F]) + b"1763-L16BWA " + bytes([0x42, 0x00]))
        if cmd != 0x0F:
            return bytes([cmd | 0x40, 0x10]) + tns
        if fnc in (0xA2, 0xAA, 0xAB):
            size = d[0]
            fnum, i = _f(d, 1)
            ftype = d[i]
            elem, i = _f(d, i + 1)
            sub, i = _f(d, i)
            if fnum not in self.files:
                return err(0x06)
            t, buf = self.files[fnum]
            if t != ftype:
                return err(0x11)
            es = self.SIZES[t]
            off = elem * es + sub * 2 if es == 6 else (elem + sub) * es if t in (0x8B, 0x8C) else elem * es
            if off + size > len(buf):
                return err(0x07)
            if fnc == 0xA2:
                return ok(bytes(buf[off : off + size]))
            if self.mode_program:
                return bytes([cmd | 0x40, 0x70]) + tns
            if fnc == 0xAA:
                buf[off : off + size] = d[i : i + size]
                return ok()
            mask = int.from_bytes(d[i : i + size], "little")
            val = int.from_bytes(d[i + size : i + 2 * size], "little")
            old = int.from_bytes(buf[off : off + size], "little")
            buf[off : off + size] = ((old & ~mask) | (val & mask)).to_bytes(size, "little")
            return ok()
        if fnc in (0x68, 0x67):
            # PLC-5 typed read/write: packet offset, total, system address (mask + levels), ...
            mask = d[4]
            i = 5
            levels = []
            for bit in range(8):
                if mask >> bit & 1:
                    v, i = _f(d, i)
                    levels.append(v)
            fnum, elem = levels[1], levels[2]
            sub = levels[3] if len(levels) > 3 else 0
            t, buf = self.files[fnum]
            es = self.SIZES[t]
            off = elem * es + sub * 2
            if fnc == 0x68:
                cnt = struct.unpack("<H", d[i : i + 2])[0]
                n = cnt * (2 if sub or es == 6 else es)
                elem_tid = 8 if t == 0x8A else 4
                elem_desc = bytes([0x94, 8]) if elem_tid == 8 else bytes([0x42])
                arr = bytes([0x99, 0x09, len(elem_desc) + n])
                return ok(arr + elem_desc + bytes(buf[off : off + n]))
            # write: skip type/data params (array descriptor then element descriptor)
            from wirepilot.protocols.pccc import parse_type_param

            _t, _s, i = parse_type_param(d, i)
            _t, _s, i = parse_type_param(d, i)
            data = d[i:]
            buf[off : off + len(data)] = data
            return ok()
        return bytes([cmd | 0x40, 0x10]) + tns


# --------------------------------------------------------------------------- EtherNet/IP + CIP server

ATOMIC_SIZE = {0xC1: 1, 0xC2: 1, 0xC3: 2, 0xC4: 4, 0xC5: 8, 0xC7: 2, 0xC8: 4, 0xCA: 4, 0xCB: 8, 0xD3: 4}


def logix_string(s: str) -> bytes:
    raw = s.encode()
    return struct.pack("<i", len(raw)) + raw.ljust(82, b"\x00") + b"\x00\x00"


class FakeEnipServer:
    """mode: "controllogix" (direct = EN2T, CPU at backplane slot cpu_slot), "compact" (direct = CPU too),
    "micro800" (direct only), "slc" (direct = SLC/MicroLogix with PCCC only), "drive" (PowerFlex)."""

    def __init__(self, mode: str = "controllogix", cpu_slot: int = 0, max_reply: int = 120, tags_per_reply: int = 3):
        self.mode = mode
        self.cpu_slot = cpu_slot
        self.max_reply = max_reply
        self.tags_per_reply = tags_per_reply
        self.slc = FakeSlc()
        self.sessions: set[int] = set()
        self.next_session = 0x1000
        self.connections: dict[int, int] = {}  # o_t -> t_o
        self.requests: list[bytes] = []  # CIP requests reaching the CPU
        # Logix tags: name -> [type, handle, element size, bytearray]
        self.tags: dict[str, list] = {
            "TotalCount": [0xC4, None, 4, bytearray(struct.pack("<i", 1234))],
            "Rate": [0xCA, None, 4, bytearray(struct.pack("<f", 2.5))],
            "Flag": [0xC1, None, 1, bytearray(b"\x01")],
            "Big": [0xC4, None, 4, bytearray(b"".join(struct.pack("<i", i * 3) for i in range(300)))],
            "Bits": [0xD3, None, 4, bytearray(struct.pack("<I", 0x80000005))],
            "Status": [0xC4, None, 4, bytearray(struct.pack("<i", 0b1010))],
            "Msg": [0x02A0, 0x0FCE, 88, bytearray(logix_string("hello"))],
            "Recipe": [0x02A0, 0x1234, 8, bytearray(bytes(range(24)))],
            "Recipe.Temp": [0xCA, None, 4, bytearray(struct.pack("<f", 72.5))],
            "Program:MainProgram.Speed": [0xC3, None, 2, bytearray(struct.pack("<h", 55))],
        }
        # symbol list: controller scope and per program (name, type word)
        self.symbols = [("TotalCount", 0x00C4), ("Rate", 0x00CA), ("Flag", 0x00C1), ("Big", 0x20C4), ("Msg", 0x8FCE), ("Recipe", 0x8123), ("Program:MainProgram", 0x1068), ("__hidden", 0x10C4), ("Map:Local", 0x1069), ("Local:1:I", 0x8F00)]
        self.program_symbols = {"MainProgram": [("Speed", 0x00C3), ("Routine:MainRoutine", 0x106D)]}
        # drive parameters: number -> [data type, value bytes, name, units, decimals]
        self.params = {41: [0xC7, bytearray(struct.pack("<H", 1000)), "Accel Time 1", "Secs", 2], 37: [0xC7, bytearray(struct.pack("<H", 6000)), "Maximum Freq", "Hz", 2]}
        self.dpi = {41: bytearray(struct.pack("<H", 1000))}
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(4)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass

    # -- socket handling
    def _serve(self) -> None:
        self._sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                s, _ = self._sock.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(target=self._client, args=(s,), daemon=True).start()

    def _client(self, s: socket.socket) -> None:
        s.settimeout(0.2)
        buf = b""
        try:
            while not self._stop.is_set():
                try:
                    chunk = s.recv(4096)
                except socket.timeout:
                    continue
                if not chunk:
                    return
                buf += chunk
                while len(buf) >= 24 and len(buf) >= 24 + struct.unpack("<H", buf[2:4])[0]:
                    n = 24 + struct.unpack("<H", buf[2:4])[0]
                    pkt, buf = buf[:n], buf[n:]
                    rep = self._encap(pkt)
                    if rep is None:
                        s.close()
                        return
                    s.sendall(rep)
        except OSError:
            pass
        finally:
            s.close()

    def _encap(self, pkt: bytes) -> bytes | None:
        cmd, ln, sess, _st, ctx, _opt = struct.unpack("<HHII8sI", pkt[:24])
        data = pkt[24:]

        def reply(body: bytes, session: int = sess, status: int = 0) -> bytes:
            return struct.pack("<HHII8sI", cmd, len(body), session, status, ctx, 0) + body

        if cmd == 0x0063:
            name = b"1756-EN2T/D"
            item = struct.pack("<H", 1) + struct.pack(">HH4s8s", 2, 44818, socket.inet_aton("127.0.0.1"), b"\x00" * 8) + struct.pack("<HHHBBHI", 1, 0x0C, 166, 11, 2, 0x0030, 0xC0FFEE01) + bytes([len(name)]) + name + b"\x03"
            return reply(struct.pack("<HHH", 1, 0x0C, len(item)) + item, 0)
        if cmd == 0x0004:
            item = struct.pack("<HH", 1, 0x0120) + b"Communications\x00\x00"
            return reply(struct.pack("<HHH", 1, 0x100, len(item)) + item, 0)
        if cmd == 0x0065:
            self.next_session += 1
            self.sessions.add(self.next_session)
            return reply(data, self.next_session)
        if cmd == 0x0066:
            self.sessions.discard(sess)
            return None
        if cmd in (0x006F, 0x0070):
            if sess not in self.sessions:
                return reply(b"", sess, 0x64)
            count = struct.unpack("<H", data[6:8])[0]
            i = 8
            items = []
            for _ in range(count):
                t, n = struct.unpack("<HH", data[i : i + 4])
                items.append((t, data[i + 4 : i + 4 + n]))
                i += 4 + n
            if cmd == 0x006F:
                cip_rep = self.cip(items[1][1])
                body = struct.pack("<IHH", 0, 0, 2) + struct.pack("<HH", 0, 0) + struct.pack("<HH", 0xB2, len(cip_rep)) + cip_rep
                return reply(body)
            o_t = struct.unpack("<I", items[0][1])[0]
            seq = items[1][1][:2]
            if o_t not in self.connections:
                return reply(b"", sess, 0x03)
            cip_rep = self.cpu(items[1][1][2:])
            d = seq + cip_rep
            body = struct.pack("<IHH", 0, 0, 2) + struct.pack("<HHI", 0xA1, 4, self.connections[o_t]) + struct.pack("<HH", 0xB1, len(d)) + d
            return reply(body)
        return reply(b"", sess, 0x01)

    # -- CIP
    @staticmethod
    def rep(service: int, status: int = 0, data: bytes = b"", ext: list[int] | None = None) -> bytes:
        ext = ext or []
        return bytes([service | 0x80, 0, status, len(ext)]) + b"".join(struct.pack("<H", e) for e in ext) + data

    @staticmethod
    def parse_path(path: bytes) -> dict:
        out: dict = {"symbols": [], "class": None, "instance": None, "attribute": None, "elements": []}
        i = 0
        while i < len(path):
            seg = path[i]
            if seg == 0x91:
                n = path[i + 1]
                name = path[i + 2 : i + 2 + n].decode()
                out["symbols"].append([name, []])
                i += 2 + n + (n % 2)
            elif seg in (0x28, 0x29, 0x2A):
                if seg == 0x28:
                    v, i = path[i + 1], i + 2
                elif seg == 0x29:
                    v, i = struct.unpack("<H", path[i + 2 : i + 4])[0], i + 4
                else:
                    v, i = struct.unpack("<I", path[i + 2 : i + 6])[0], i + 6
                if out["symbols"]:
                    out["symbols"][-1][1].append(v)
                out["elements"].append(v)
            elif seg & 0xFC in (0x20, 0x24, 0x30):
                key = {0x20: "class", 0x24: "instance", 0x30: "attribute"}[seg & 0xFC]
                if seg & 3 == 0:
                    v, i = path[i + 1], i + 2
                elif seg & 3 == 1:
                    v, i = struct.unpack("<H", path[i + 2 : i + 4])[0], i + 4
                else:
                    v, i = struct.unpack("<I", path[i + 2 : i + 6])[0], i + 6
                out[key] = v
            else:
                raise ValueError(f"bad segment 0x{seg:02X}")
        return out

    def cip(self, msg: bytes) -> bytes:
        """Unconnected request arriving at the module that owns the IP."""
        service, words = msg[0], msg[1]
        path = msg[2 : 2 + 2 * words]
        data = msg[2 + 2 * words :]
        if path == bytes([0x20, 0x06, 0x24, 0x01]):
            if service == 0x52:
                size = struct.unpack("<H", data[2:4])[0]
                inner = data[4 : 4 + size]
                j = 4 + size + (size % 2)
                rwords = data[j]
                route = data[j + 2 : j + 2 + 2 * rwords]
                if self.mode in ("micro800", "slc", "drive"):
                    return self.rep(0x52, 0x01, ext=[0x0311])
                if route[:1] != b"\x01" or len(route) != 2:
                    return self.rep(0x52, 0x01, ext=[0x0311])
                slot = route[1]
                if slot == self.cpu_slot:
                    return self.cpu(inner)
                if slot == 1:
                    return self.module(inner)
                return self.rep(0x52, 0x01, ext=[0x0312])
            if service in (0x54, 0x5B):
                return self.forward_open(service, data)
            if service == 0x4E:
                ser, ven, oser = struct.unpack("<HHI", data[2:10])
                self.connections.clear()
                return self.rep(0x4E, 0, struct.pack("<HHI", ser, ven, oser) + b"\x00\x00")
        if self.mode == "controllogix":
            return self.module(msg)
        return self.cpu(msg)

    def forward_open(self, service: int, data: bytes) -> bytes:
        t_o, ser, ven, oser = struct.unpack("<IHHI", data[6:18])
        o_t = 0x70000000 + len(self.connections) + 1
        self.connections[o_t] = t_o
        return self.rep(service, 0, struct.pack("<IIHHIII", o_t, t_o, ser, ven, oser, 2000000, 2000000) + b"\x00\x00")

    def module(self, msg: bytes) -> bytes:
        service, words = msg[0], msg[1]
        p = self.parse_path(msg[2 : 2 + 2 * words])
        if service == 0x01 and p["class"] == 1:
            return self.rep(0x01, 0, self.identity("1756-EN2T/D", 0x0C, 166))
        return self.rep(service, 0x08)

    @staticmethod
    def identity(name: str, dtype: int, product: int) -> bytes:
        raw = name.encode()
        return struct.pack("<HHHBBHI", 1, dtype, product, 33, 11, 0x3060, 0x00ABCDEF) + bytes([len(raw)]) + raw

    def tag_lookup(self, p: dict) -> tuple[str, int]:
        """Join symbolic segments into our tag names; returns (name, element index)."""
        syms = p["symbols"]
        name = ".".join(s for s, _ in syms)
        index = syms[-1][1][0] if syms and syms[-1][1] else 0
        if len(syms) > 1 and syms[0][1]:
            name = syms[0][0] + "." + ".".join(s for s, _ in syms[1:])
        return name, index

    def cpu(self, msg: bytes) -> bytes:
        self.requests.append(msg)
        service, words = msg[0], msg[1]
        raw_path = msg[2 : 2 + 2 * words]
        data = msg[2 + 2 * words :]
        p = self.parse_path(raw_path)
        if service == 0x0A and p["class"] == 2:
            n = struct.unpack("<H", data[:2])[0]
            offs = [struct.unpack("<H", data[2 + 2 * k : 4 + 2 * k])[0] for k in range(n)] + [len(data)]
            reps = [self.cpu(data[offs[k] : offs[k + 1]]) for k in range(n)]
            pos = 2 + 2 * n
            table = b""
            for r in reps:
                table += struct.pack("<H", pos)
                pos += len(r)
            status = 0x1E if any(r[2] for r in reps) else 0
            return self.rep(0x0A, status, struct.pack("<H", n) + table + b"".join(reps))
        if p["class"] == 1 and service == 0x01:
            if self.mode == "slc":
                return self.rep(0x01, 0, self.identity("1763-L16BWA B/7.00", 0x0E, 90))
            if self.mode == "drive":
                return self.rep(0x01, 0, self.identity("PowerFlex 525 2HP 240V", 0x7B, 9))
            return self.rep(0x01, 0, self.identity("1756-L83E/B", 0x0E, 168))
        if p["class"] == 0x67 and service == 0x4B:
            n = data[0]
            return self.rep(0x4B, 0, data[:n] + self.slc.process(data[n:]))
        if p["class"] in (0x0F, 0x93) and service in (0x0E, 0x10):
            if self.mode not in ("drive",):
                return self.rep(service, 0x05)
            if p["class"] == 0x93:
                if p["instance"] not in self.dpi or p["attribute"] != 9:
                    return self.rep(service, 0x05)
                if service == 0x10:
                    self.dpi[p["instance"]][:] = data
                    return self.rep(service)
                return self.rep(service, 0, bytes(self.dpi[p["instance"]]))
            prm = self.params.get(p["instance"])
            if prm is None:
                return self.rep(service, 0x05)
            attrs = {1: bytes(prm[1]), 5: bytes([prm[0]]), 7: bytes([len(prm[2])]) + prm[2].encode(), 8: bytes([len(prm[3])]) + prm[3].encode(), 21: bytes([prm[4]])}
            if service == 0x10:
                if p["attribute"] != 1:
                    return self.rep(service, 0x0E)
                if len(data) != len(prm[1]):
                    return self.rep(service, 0x13 if len(data) < len(prm[1]) else 0x15)
                prm[1][:] = data
                return self.rep(service)
            if p["attribute"] not in attrs:
                return self.rep(service, 0x14)
            return self.rep(service, 0, attrs[p["attribute"]])
        if self.mode in ("slc", "drive"):
            return self.rep(service, 0x08)
        if service == 0x55 and p["class"] == 0x6B:
            if p["symbols"]:
                prog = p["symbols"][0][0].split(":", 1)[1]
                syms = self.program_symbols.get(prog)
                if syms is None:
                    return self.rep(0x55, 0x05)
            else:
                syms = self.symbols
            start = p["instance"] or 0
            attrs = struct.unpack(f"<{data[0]}H", data[2 : 2 + 2 * data[0]])
            out = b""
            listed = [(k + 1, s) for k, s in enumerate(syms) if k + 1 >= start][: self.tags_per_reply]
            for inst, (name, typ) in listed:
                out += struct.pack("<IH", inst, len(name)) + name.encode() + struct.pack("<H", typ)
                if 7 in attrs:
                    out += struct.pack("<HIII", 4, 0, 0, 0)
            more = listed and listed[-1][0] < len(syms)
            return self.rep(0x55, 0x06 if more else 0, out)
        if service in (0x4C, 0x4D, 0x52, 0x53, 0x4E) and p["symbols"]:
            name, index = self.tag_lookup(p)
            if name not in self.tags:
                return self.rep(service, 0x04, ext=[0x0000])
            typ, handle, es, buf = self.tags[name]
            tbytes = struct.pack("<H", typ) + (struct.pack("<H", handle) if handle is not None else b"")
            base = index * es
            if service == 0x4C:
                count = struct.unpack("<H", data[:2])[0]
                if base + count * es > len(buf):
                    return self.rep(service, 0xFF, ext=[0x2105])
                chunk = bytes(buf[base : base + count * es])
                if len(chunk) > self.max_reply:
                    return self.rep(service, 0x06, tbytes + chunk[: self.max_reply // es * es])
                return self.rep(service, 0, tbytes + chunk)
            if service == 0x52:
                count, off = struct.unpack("<HI", data[:6])
                total = count * es
                if base + total > len(buf):
                    return self.rep(service, 0xFF, ext=[0x2105])
                n = min(self.max_reply // es * es, total - off)
                more = off + n < total
                return self.rep(service, 0x06 if more else 0, tbytes + bytes(buf[base + off : base + off + n]))
            if service in (0x4D, 0x53):
                wt = struct.unpack("<H", data[:2])[0]
                k = 2
                if wt == 0x02A0:
                    if struct.unpack("<H", data[2:4])[0] != handle:
                        return self.rep(service, 0xFF, ext=[0x2107])
                    k = 4
                if wt != typ:
                    return self.rep(service, 0xFF, ext=[0x2107])
                count = struct.unpack("<H", data[k : k + 2])[0]
                k += 2
                off = 0
                if service == 0x53:
                    off = struct.unpack("<I", data[k : k + 4])[0]
                    k += 4
                payload = data[k:]
                if base + off + len(payload) > len(buf) or (service == 0x4D and len(payload) != count * es):
                    return self.rep(service, 0xFF, ext=[0x2105])
                buf[base + off : base + off + len(payload)] = payload
                return self.rep(service)
            if service == 0x4E:
                size = struct.unpack("<H", data[:2])[0]
                orm = int.from_bytes(data[2 : 2 + size], "little")
                andm = int.from_bytes(data[2 + size : 2 + 2 * size], "little")
                old = int.from_bytes(buf[base : base + size], "little")
                buf[base : base + size] = ((old | orm) & andm).to_bytes(size, "little")
                return self.rep(service)
        return self.rep(service, 0x08)


# --------------------------------------------------------------------------- DF1 slave


class FakeDf1Slave(Transport):
    """A DF1 processor on a serial line. Options to exercise the link layer:
    nak_first: NAK this many incoming messages before accepting; drop_first_ack: stay silent on the
    first message (master must ENQ); corrupt_first_reply: send the first reply with a bad check."""

    kind = "serial"

    def __init__(self, slc: FakeSlc | None = None, checksum: str = "crc", duplex: str = "full", station: int = 1, nak_first: int = 0, drop_first_ack: bool = False, corrupt_first_reply: bool = False, duplicate_reply: bool = False):
        self.slc = slc or FakeSlc()
        self.checksum = checksum
        self.duplex = duplex
        self.station = station
        self.nak_first = nak_first
        self.drop_first_ack = drop_first_ack
        self.corrupt_first_reply = corrupt_first_reply
        self.duplicate_reply = duplicate_reply
        self.parser = df1.Df1Parser(checksum, half_duplex_slave_side=duplex == "half")
        self._q: deque[bytes] = deque()
        self._lock = threading.Lock()
        self._open = False
        self.last_response = df1.DLE_NAK
        self.last_app: bytes | None = None
        self.last_reply_frame = b""
        self.pending: bytes | None = None
        self.received: list[tuple] = []
        self.enqs = 0
        self.held = b""

    def open(self) -> None:
        self._open = True

    def close(self) -> None:
        self._open = False

    @property
    def is_open(self) -> bool:
        return self._open

    def describe(self) -> dict:
        return {"kind": "serial", "port": "fake-df1", "baudrate": 19200, "framing": "8N1"}

    def configure(self, **settings) -> dict:
        return self.describe()

    def _out(self, b: bytes) -> None:
        with self._lock:
            self._q.append(b)

    def _reply_for(self, app: bytes) -> bytes:
        rep = self.slc.process(app[2:])
        return bytes([app[1], app[0]]) + rep

    def write(self, data: bytes, **meta) -> None:
        for tok in self.parser.feed(data):
            self.received.append(tok)
            kind = tok[0]
            if self.duplex == "full":
                if kind == "msg":
                    _, app, ok, _st = tok
                    if not ok:
                        self.last_response = df1.DLE_NAK
                        self._out(df1.DLE_NAK)
                        continue
                    if self.nak_first > 0:
                        self.nak_first -= 1
                        self.last_response = df1.DLE_NAK
                        self._out(df1.DLE_NAK)
                        continue
                    self.last_response = df1.DLE_ACK
                    hold = self.drop_first_ack
                    if hold:
                        self.drop_first_ack = False
                    else:
                        self._out(df1.DLE_ACK)
                    if app == self.last_app:
                        continue  # duplicate: ACK, do not execute again
                    self.last_app = app
                    rf = df1.frame(self._reply_for(app), self.checksum)
                    self.last_reply_frame = rf
                    if hold:  # ACK "lost" and reply delayed until the master asks with ENQ
                        self.held = rf
                        continue
                    if self.corrupt_first_reply:
                        self.corrupt_first_reply = False
                        rf = rf[:-1] + bytes([rf[-1] ^ 0xFF])
                    self._out(rf)
                    if self.duplicate_reply:
                        self._out(self.last_reply_frame)
                elif kind == "enq":
                    self.enqs += 1
                    self._out(self.last_response)
                    if self.held:
                        self._out(self.held)
                        self.held = b""
                elif kind == "nak":
                    self._out(self.last_reply_frame)
            else:
                if kind == "msg":
                    _, app, ok, st = tok
                    if st != self.station:
                        continue
                    if not ok:
                        self._out(df1.DLE_NAK)
                        continue
                    self._out(df1.DLE_ACK)
                    self.pending = df1.frame_half_slave(self.station, self._reply_for(app), self.checksum)
                elif kind == "poll" and tok[1] == self.station:
                    if self.pending:
                        self._out(self.pending)
                        self.last_reply_frame = self.pending
                    else:
                        self._out(df1.DLE_EOT)
                elif kind == "ack":
                    self.pending = None
                elif kind == "nak":
                    pass  # pending stays and is sent again at the next poll

    def read(self, timeout: float) -> list[Frame]:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            with self._lock:
                if self._q:
                    data = b"".join(self._q)
                    self._q.clear()
                    return [Frame(data)]
            time.sleep(0.002)
        return []
