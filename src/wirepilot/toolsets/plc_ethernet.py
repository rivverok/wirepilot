"""Ethernet PLC protocols: Siemens S7comm, Omron FINS, Mitsubishi MC protocol (SLMP),
Beckhoff ADS, and a combined PLC identification probe.

Session tools take a `connection` id from open_tcp / open_udp. The protocol state of each
connection (S7 negotiated PDU, FINS node numbers, MC frame settings, ADS NetIds) is kept in
dicts keyed by that id; the *_setup / s7_connect tools set it.
"""

from __future__ import annotations

import struct
import time
from typing import Any

from ..protocols import ProtocolError
from ..protocols import ads as adsp
from ..protocols import fins as finsp
from ..protocols import mcprotocol as mcp
from ..protocols import s7comm as s7
from ..protocols.modbus import decode_registers

WORD_DTYPES = ("uint16", "int16", "uint32", "int32", "float32", "float64", "hex", "ascii")


def _decode_words(words: list[int], dtype: str, word_order: str) -> list[Any]:
    if dtype == "bcd":
        out = []
        for w in words:
            digits = [(w >> s) & 0xF for s in (12, 8, 4, 0)]
            out.append(None if any(d > 9 for d in digits) else int("".join(map(str, digits))))
        return out
    if dtype == "ascii":
        # Omron and Mitsubishi store two characters per word; Omron high byte first, Mitsubishi low byte first.
        b = b"".join(struct.pack(">H" if word_order == "big" else "<H", w) for w in words)
        return [b.decode("latin-1").rstrip("\x00")]
    if dtype not in WORD_DTYPES:
        raise ValueError(f"dtype must be one of {', '.join(WORD_DTYPES)}, bcd")
    return decode_registers(words, dtype, word_order)


def _as_list(value: Any) -> list[Any]:
    if value is None:
        raise ValueError("give a value (a number, true/false, or a list of them)")
    return list(value) if isinstance(value, (list, tuple)) else [value]


def _last_octet(ip: str) -> int:
    try:
        return int(ip.strip().split(".")[-1]) & 0xFF
    except ValueError:
        return 0


def register(tool, conn, manager) -> None:
    from ..tools import ToolFailure

    s7_sessions: dict[str, s7.S7Session] = {}
    s7_owner: dict[str, Any] = {}  # connection id -> the Connection the session was made on
    fins_nodes: dict[str, dict[str, Any]] = {}
    mc_settings: dict[str, dict[str, Any]] = {}
    ads_addrs: dict[str, adsp.AmsAddr] = {}

    def _temp(kind: str, host: str, port: int, timeout: float):
        params: dict[str, Any] = {"host": host, "port": port}
        if kind == "tcp":
            params["connect_timeout"] = timeout
        return manager.open(kind, name=f"probe {host}:{port}", **params)

    def _close(c) -> None:
        try:
            manager.close(c.id)
        except Exception:
            pass

    # ================================================================== Siemens S7

    def _s7(connection: str, timeout: float) -> s7.S7Client:
        c = conn(connection)
        sess = s7_sessions.get(connection)
        if sess is None:
            raise ToolFailure(f"{connection} has no S7 session: call s7_connect first (on a fresh open_tcp(host, 102))")
        return s7.S7Client(c, sess, timeout)

    @tool
    def s7_connect(
        connection: str,
        rack: int = 0,
        slot: int = 1,
        connection_type: str = "pg",
        local_tsap: int | None = None,
        remote_tsap: int | None = None,
        pdu_size: int = 960,
        timeout: float = 2.0,
    ) -> dict:
        """Start an S7comm session on a TCP connection opened with open_tcp(host, 102): COTP connect
        (rack/slot -> TSAP) and S7 Setup Communication (negotiates the PDU size). Must be the first
        thing sent on that TCP connection; if it fails, close the connection and open a new one.

        rack/slot: S7-1200/1500 rack 0 slot 1 (slot 0 also works on most); S7-300 rack 0 slot 2;
        S7-400 the CPU's slot. connection_type: pg (default), op, basic.
        LOGO! 8 / S7-200 SMART use fixed TSAPs: give local_tsap / remote_tsap instead of rack/slot,
        e.g. LOGO! local_tsap=0x0100 remote_tsap=0x0200 (or 0x0300); S7-200 SMART remote_tsap=0x0301
        or 0x0101 (community values, unverified).
        S7-1200/1500: PUT/GET access must be enabled in the CPU and DBs must be non-optimized.
        Example: s7_connect("tcp1", rack=0, slot=1)."""
        c = conn(connection)
        if c.transport.kind != "tcp":
            raise ToolFailure("S7comm runs over TCP port 102: open_tcp(host, 102) first")
        existing = s7_sessions.get(connection)
        if existing is not None and s7_owner.get(connection) is c:
            return {
                "connected": True,
                "already_connected": True,
                "local_tsap": f"0x{existing.local_tsap:04X}",
                "remote_tsap": f"0x{existing.remote_tsap:04X}",
                "pdu_size": existing.pdu_size,
                "note": "this TCP connection already has an S7 session; for another rack/slot close it and open a new one",
            }
        cl = s7.S7Client(c, timeout=timeout)
        sess = cl.connect(rack, slot, connection_type, local_tsap, remote_tsap, pdu_size)
        s7_sessions[connection] = sess
        s7_owner[connection] = c
        return {
            "connected": True,
            "local_tsap": f"0x{sess.local_tsap:04X}",
            "remote_tsap": f"0x{sess.remote_tsap:04X}",
            "pdu_size": sess.pdu_size,
            "max_parallel_jobs": [sess.max_amq_calling, sess.max_amq_called],
            "frames": cl.last,
        }

    def _s7_value_out(a: s7.S7Address, raw: bytes, count: int, dtype: str | None) -> dict[str, Any]:
        if a.area == "T":
            words = [struct.unpack(">H", raw[i : i + 2])[0] for i in range(0, len(raw) - 1, 2)]
            return {"raw_words": [f"0x{w:04X}" for w in words], "values_ms": [s7.decode_s5time(w) for w in words], "note": "S5TIME timer values in ms (None = not valid BCD)"}
        if a.area == "C":
            words = [struct.unpack(">H", raw[i : i + 2])[0] for i in range(0, len(raw) - 1, 2)]
            return {"raw_words": [f"0x{w:04X}" for w in words], "values": [s7.decode_bcd_counter(w) for w in words]}
        dt = (dtype or s7.DEFAULT_DTYPE[a.size]).lower()
        if a.size == "X":
            return {"value": bool(raw[0] & 1) if raw else None, "dtype": "bool"}
        if dt in ("string", "hex"):
            vals = s7.decode(raw, dt, 1)
        else:
            size = s7.DTYPES[dt][1] if dt in s7.DTYPES else a.nbytes
            vals = s7.decode(raw, dt, len(raw) // size)
        out: dict[str, Any] = {"values": vals, "dtype": dt}
        if len(vals) == 1 and count == 1 and dt not in ("hex",):
            out["value"] = vals[0]
        return out

    @tool
    def s7_read(connection: str, address: str, count: int = 1, dtype: str | None = None, timeout: float = 2.0) -> dict:
        """Read from an S7 PLC (after s7_connect). address: DB1.DBX0.3 (bit), DB1.DBB0 (byte),
        DB1.DBW2 (word), DB1.DBD4 (dword), M0.1 / MB0 / MW10 / MD20, I0.0 / IB0 / IW2, Q0.0 / QB0 / QW4,
        T5 (timer, S5TIME), C3 (counter, BCD). German mnemonics E/A work too.
        count: number of elements of the address size (bytes for DBB, words for DBW, ...).
        dtype decodes the bytes: byte, sint, word, int, dword, dint, real, lreal, char, string (S7 STRING
        starting at the address: give the byte address and count = max length + 2), hex.
        Default: bool for bits, byte, word, dword. REAL needs a D address: DB1.DBD4 dtype=real.
        Large reads are split into several requests by the negotiated PDU size.
        Examples: s7_read("tcp1","DB1.DBD4",dtype="real"); s7_read("tcp1","MW10",count=4,dtype="int")."""
        a = s7.parse_address(address)
        dt = dtype.lower() if dtype else None
        n = count
        if dt in ("real", "dint", "udint", "dword", "lreal", "int", "word", "uint", "time") and a.size in ("B", "W", "D"):
            # count elements of dtype, starting at the address byte
            n = (s7.DTYPES[dt][1] * count + a.nbytes - 1) // a.nbytes
        cl = _s7(connection, timeout)
        raw = cl.read(s7.address_item(a, n))
        return {"address": address, **_s7_value_out(a, raw, count, dt), "bytes": raw.hex(" "), "frames": cl.last}

    @tool
    def s7_read_multi(connection: str, addresses: list[str], timeout: float = 2.0) -> dict:
        """Read several S7 addresses in as few requests as the PDU allows (multi-item Read Var,
        at most 20 items per request). Each address is decoded with its default type (bool, byte,
        word, dword); items that fail report their return code without failing the others.
        Example: s7_read_multi("tcp1", ["DB1.DBW0", "M0.1", "IB0", "QW4"])."""
        parsed = [s7.parse_address(x) for x in addresses]
        cl = _s7(connection, timeout)
        results = cl.read_items([s7.address_item(a) for a in parsed])
        out = []
        for text, a, r in zip(addresses, parsed, results):
            if r["ok"]:
                out.append({"address": text, "ok": True, **_s7_value_out(a, r["data"], 1, None), "bytes": r["data"].hex(" ")})
            else:
                out.append({"address": text, "ok": False, "error": r["error"]})
        return {"items": out, "frames": cl.last}

    @tool
    def s7_write(connection: str, address: str, value: Any, dtype: str | None = None, timeout: float = 2.0) -> dict:
        """Write to an S7 PLC (after s7_connect). CAUTION: this changes memory in a running machine
        controller; outputs and program behaviour can change immediately. Confirm the address and value
        with the user before writing, and never write Q (outputs) or I areas without explicit consent.
        address as in s7_read; value: a number / true/false, or a list for consecutive elements.
        dtype: bool, byte, sint, word, int, dword, dint, real, lreal, char (default from the address size).
        Examples: s7_write("tcp1","DB1.DBX0.3",true); s7_write("tcp1","DB1.DBD4",12.5,dtype="real");
        s7_write("tcp1","MW10",[1,2,3],dtype="int")."""
        a = s7.parse_address(address)
        vals = _as_list(value)
        cl = _s7(connection, timeout)
        if a.size == "X":
            if len(vals) != 1:
                raise ToolFailure("a bit address takes one value")
            payload = b"\x01" if vals[0] else b"\x00"
        elif a.area in ("T", "C"):
            payload = b"".join(struct.pack(">H", int(v) & 0xFFFF) for v in vals)
        else:
            dt = (dtype or s7.DEFAULT_DTYPE[a.size]).lower()
            payload = s7.encode(vals, dt)
        item = s7.address_item(a, 1)
        if a.size != "X":
            item = s7.ReadItem(item.area, item.db, item.start, len(payload) // (2 if a.area in ("T", "C") else 1))
        c = conn(connection)
        c.note(f"S7 write {address} = {vals}")
        cl.write_item(item, payload)
        return {"written": address, "values": vals, "bytes": payload.hex(" "), "frames": cl.last}

    @tool
    def s7_cpu_info(connection: str, timeout: float = 2.0) -> dict:
        """Identify the S7 CPU (after s7_connect): order number and firmware (SZL 0x0011), module name,
        type, serial number, plant id, copyright (SZL 0x001C), and RUN/STOP state (SZL 0x0424).
        Parts the CPU does not support are reported as errors without failing the rest."""
        cl = _s7(connection, timeout)
        out: dict[str, Any] = {}
        for key, fn in (("order", cl.order_code), ("component", cl.cpu_info), ("state", cl.cpu_state)):
            try:
                out[key] = fn()
            except ProtocolError as e:
                out[key] = {"error": str(e)}
        return out

    @tool
    def s7_cpu_state(connection: str, timeout: float = 2.0) -> dict:
        """CPU operating mode (RUN, STOP, STARTUP...) from SZL 0x0424, after s7_connect."""
        cl = _s7(connection, timeout)
        return {**cl.cpu_state(), "frames": cl.last}

    @tool
    def s7_read_szl(connection: str, szl_id: int, index: int = 0, timeout: float = 2.0) -> dict:
        """Read any System Status List (SZL) by id and index, after s7_connect; records returned as hex.
        Useful ids: 0x0011 module identification, 0x001C component identification, 0x0424 CPU mode,
        0x0131 communication capabilities (index 1..), 0x0000 list of available SZL ids."""
        cl = _s7(connection, timeout)
        r = cl.read_szl(szl_id, index)
        return {
            "szl_id": f"0x{r['szl_id']:04X}",
            "index": f"0x{r['index']:04X}",
            "record_length": r["record_length"],
            "count": r["count"],
            "records": [x.hex(" ") for x in r["records"]],
        }

    def _s7_probe(host: str, port: int, slots: list[int], rack: int, timeout: float) -> dict[str, Any]:
        tried = []
        for slot in slots:
            try:
                c = _temp("tcp", host, port, timeout)
            except Exception as e:
                return {"found": False, "error": f"cannot connect to {host}:{port}: {e}"}
            try:
                cl = s7.S7Client(c, timeout=timeout)
                sess = cl.connect(rack, slot)
                out: dict[str, Any] = {"found": True, "rack": rack, "slot": slot, "pdu_size": sess.pdu_size}
                if tried:
                    out["tried"] = tried
                for key, fn in (("order", cl.order_code), ("component", cl.cpu_info), ("state", cl.cpu_state)):
                    try:
                        out[key] = fn()
                    except ProtocolError as e:
                        out[key] = {"error": str(e)}
                return out
            except ProtocolError as e:
                tried.append({"slot": slot, "error": str(e)})
            finally:
                _close(c)
        return {"found": False, "tried": tried}

    @tool
    def s7_identify(host: str, port: int = 102, rack: int = 0, slots: list[int] | None = None, timeout: float = 1.5) -> dict:
        """Find and identify a Siemens S7 PLC at host without keeping a connection: tries rack/slot
        combinations (default slots 1, 2, 0) on fresh TCP connections, then reads order number, module
        name, serial and CPU state. Read-only. Example: s7_identify("192.168.0.1")."""
        return _s7_probe(host, port, slots or [1, 2, 0], rack, timeout)

    # ================================================================== Omron FINS

    def _fins(connection: str, timeout: float) -> finsp.FinsClient:
        c = conn(connection)
        st = fins_nodes.get(connection)
        if st is None:
            host = c.transport.describe().get("host", "")
            st = {"nodes": finsp.FinsNodes(da1=_last_octet(host), sa1=_last_octet(adsp.local_ip_for(host)) if host else 0), "handshake": False}
            if st["nodes"].sa1 == st["nodes"].da1 and c.transport.kind == "udp":
                st["nodes"].sa1 = st["nodes"].da1 % 254 + 1
            fins_nodes[connection] = st
        cl = finsp.FinsClient(c, st["nodes"], timeout)
        cl.handshake_done = st["handshake"]
        return cl

    def _fins_done(connection: str, cl: finsp.FinsClient) -> None:
        fins_nodes[connection]["handshake"] = cl.handshake_done

    @tool
    def fins_setup(
        connection: str,
        plc_node: int | None = None,
        our_node: int | None = None,
        plc_network: int = 0,
        our_network: int = 0,
        plc_unit: int = 0,
        timeout: float = 2.0,
    ) -> dict:
        """Set the FINS addressing for a connection (open_udp(host, 9600) or open_tcp(host, 9600)).
        Optional: by default plc_node = last octet of the PLC's IP, our_node = last octet of this PC's
        IP, networks 0 (local), unit 0 (CPU). On TCP this also runs the FINS/TCP node address
        handshake, where the PLC assigns our node (our_node 0 = let the PLC choose).
        UDP and no reply: if the Ethernet unit uses static automatic address conversion it replies to
        UDP port 9600 on the IP whose last octet is our_node: reopen with open_udp(host, 9600,
        local_port=9600) and set our_node to this PC's last IP octet."""
        c = conn(connection)
        host = c.transport.describe().get("host", "")
        nodes = finsp.FinsNodes(
            dna=plc_network,
            da1=_last_octet(host) if plc_node is None else plc_node,
            da2=plc_unit,
            sna=our_network,
            sa1=(_last_octet(adsp.local_ip_for(host)) if our_node is None else our_node),
        )
        fins_nodes[connection] = {"nodes": nodes, "handshake": False}
        out: dict[str, Any] = {"transport": c.transport.kind}
        if c.transport.kind == "tcp":
            cl = finsp.FinsClient(c, nodes, timeout)
            out["handshake"] = cl.tcp_handshake(0 if our_node is None else our_node)
            out["frames"] = cl.last
            _fins_done(connection, cl)
        out["nodes"] = {"plc_network": nodes.dna, "plc_node": nodes.da1, "plc_unit": nodes.da2, "our_network": nodes.sna, "our_node": nodes.sa1}
        return out

    @tool
    def fins_read(connection: str, address: str, count: int = 1, bit: bool = False, dtype: str = "uint16", word_order: str = "little", timeout: float = 2.0) -> dict:
        """Read Omron PLC memory with FINS Memory Area Read (0101). address: D100 (DM), CIO0, W10, H5,
        A100, T0 / C0 (timer/counter present values), E0_100 (EM bank 0). A bit address (CIO0.05,
        W10.03) reads bits; count = number of words (or bits). dtype for words: uint16, int16, uint32,
        int32, float32, hex, bcd, ascii. word_order 'little' = low word in the first address (Omron's
        layout for 32-bit values). Works on CJ/CS/CP/NJ/NX (NJ/NX: only memory mapped as CJ memory).
        Examples: fins_read("udp1","D100",count=10); fins_read("udp1","CIO0.05")."""
        a = finsp.parse_address(address)
        cl = _fins(connection, timeout)
        r = cl.read_memory(a, count)
        _fins_done(connection, cl)
        out: dict[str, Any] = {"address": address, "frames": cl.last}
        if "bits" in r:
            out["bits"] = r["bits"]
        else:
            out["words"] = r["words"]
            if dtype != "uint16":
                out["decoded"] = _decode_words(r["words"], dtype, "big" if dtype == "ascii" else word_order)
        return out

    @tool
    def fins_write(connection: str, address: str, value: Any, timeout: float = 2.0) -> dict:
        """Write Omron PLC memory with FINS Memory Area Write (0102). CAUTION: writes change a running
        machine controller's memory; confirm the address and value with the user first.
        address as in fins_read; value: a word (0..65535) or a list of words; for a bit address
        (W10.03) true/false or a list of bits. Some areas (A, parts of CIO) are read-only or need
        PROGRAM/MONITOR mode. Example: fins_write("udp1","D100",[1,2,3])."""
        a = finsp.parse_address(address)
        vals = _as_list(value)
        cl = _fins(connection, timeout)
        conn(connection).note(f"FINS write {address} = {vals}")
        cl.write_memory(a, vals)
        _fins_done(connection, cl)
        return {"written": address, "values": vals, "frames": cl.last}

    @tool
    def fins_controller_info(connection: str, timeout: float = 2.0) -> dict:
        """Omron PLC identity and state: Controller Data Read (0501: CPU model and version) and
        Controller Status Read (0601: run/stop, PROGRAM/MONITOR/RUN mode, error flags, error message)."""
        cl = _fins(connection, timeout)
        out: dict[str, Any] = {}
        for key, fn in (("controller", cl.controller_data), ("status", cl.controller_status)):
            try:
                out[key] = fn()
            except ProtocolError as e:
                out[key] = {"error": str(e)}
        _fins_done(connection, cl)
        return out

    def _fins_probe(host: str, port: int, timeout: float, plc_node: int | None) -> dict[str, Any]:
        da1 = _last_octet(host) if plc_node is None else plc_node
        sa1 = _last_octet(adsp.local_ip_for(host))
        if sa1 == da1:
            sa1 = da1 % 254 + 1
        errors = {}
        try:
            c = _temp("udp", host, port, timeout)
        except Exception as e:
            errors["udp"] = str(e)
        else:
            try:
                cl = finsp.FinsClient(c, finsp.FinsNodes(da1=da1, sa1=sa1), timeout)
                out: dict[str, Any] = {"found": True, "transport": "udp", "plc_node": da1, "our_node": sa1, "controller": cl.controller_data()}
                try:
                    out["status"] = cl.controller_status()
                except ProtocolError as e:
                    out["status"] = {"error": str(e)}
                return out
            except ProtocolError as e:
                errors["udp"] = str(e)
            finally:
                _close(c)
        try:
            c = _temp("tcp", host, port, timeout)
        except Exception as e:
            errors["tcp"] = str(e)
            return {"found": False, "errors": errors}
        try:
            cl = finsp.FinsClient(c, finsp.FinsNodes(da1=da1), timeout)
            hs = cl.tcp_handshake(0)
            out = {"found": True, "transport": "tcp", "handshake": hs, "controller": cl.controller_data()}
            try:
                out["status"] = cl.controller_status()
            except ProtocolError as e:
                out["status"] = {"error": str(e)}
            return out
        except ProtocolError as e:
            errors["tcp"] = str(e)
            return {"found": False, "errors": errors}
        finally:
            _close(c)

    @tool
    def fins_identify(host: str, port: int = 9600, plc_node: int | None = None, timeout: float = 1.0) -> dict:
        """Find and identify an Omron PLC at host: FINS/UDP Controller Data Read (model, version) and
        Controller Status Read, falling back to FINS/TCP with the node handshake. Read-only.
        plc_node defaults to the last octet of host. Example: fins_identify("192.168.250.1")."""
        return _fins_probe(host, port, timeout, plc_node)

    # ================================================================== Mitsubishi MC protocol

    def _mc(connection: str, timeout: float) -> mcp.McClient:
        c = conn(connection)
        st = mc_settings.get(connection, {})
        route = mcp.Route(st.get("network", 0), st.get("pc", 0xFF), st.get("module_io", 0x03FF), st.get("station", 0))
        return mcp.McClient(c, ascii=st.get("ascii", False), series=st.get("series", "q"), route=route, timeout=timeout, frame=st.get("frame", "3e"))

    @tool
    def mc_setup(
        connection: str,
        series: str = "q",
        ascii: bool = False,
        frame: str = "3e",
        network: int = 0,
        pc: int = 255,
        module_io: int = 0x03FF,
        station: int = 0,
    ) -> dict:
        """Set MC protocol (SLMP) options for a connection (open_tcp or open_udp to the port configured
        in the PLC as MC/SLMP; there is no fixed port number, 5000-5010 are common choices).
        series: q (Q/L, default), iqr (uses the iQ-R extended subcommands), fx5 (iQ-F: X/Y octal), fx3
        (X/Y octal, use with frame='1e' for FX3U-ENET). ascii: true if the PLC port is set to ASCII
        code (must match the PLC's 'communication data code'). frame: 3e (default) or 1e.
        network/pc/module_io/station: routing to other stations; defaults address the connected CPU.
        Calling this is optional when the defaults fit (binary 3E, Q series)."""
        if series.lower() not in mcp.SERIES:
            raise ToolFailure(f"series must be one of {mcp.SERIES}")
        if frame.lower() not in ("3e", "1e"):
            raise ToolFailure("frame must be 3e or 1e")
        conn(connection)
        mc_settings[connection] = {"series": series.lower(), "ascii": ascii, "frame": frame.lower(), "network": network, "pc": pc, "module_io": module_io, "station": station}
        return {"connection": connection, **mc_settings[connection]}

    @tool
    def mc_read(connection: str, device: str, count: int = 1, unit: str = "word", dtype: str = "uint16", word_order: str = "little", timeout: float = 2.0) -> dict:
        """Batch read Mitsubishi devices with MC protocol (command 0401). device: D100, W1A0, R0, ZR100,
        SD0, TN0, CN0 (words); M10, X1F, Y20, B0, L0, F0, SM400, TS0, CS0 (bits). X/Y/B/W/SB/SW are hex
        on Q/L/iQ-R; on FX5/FX3 X and Y are octal (set series with mc_setup).
        unit: word (default; on bit devices reads 16 bits per word) or bit. dtype for words: uint16,
        int16, uint32, int32, float32, float64, hex, bcd, ascii; word_order 'little' = low word first
        (Mitsubishi's layout for 32-bit values).
        Examples: mc_read("tcp1","D100",count=10); mc_read("tcp1","M0",count=16,unit="bit");
        mc_read("tcp1","D200",count=2,dtype="float32")."""
        cl = _mc(connection, timeout)
        dev = mcp.parse_device(device, cl.series)
        if unit == "bit":
            return {"device": device, "bits": cl.read_bits(dev, count), "frames": cl.last}
        if unit != "word":
            raise ToolFailure("unit must be word or bit")
        words = cl.read_words(dev, count)
        out: dict[str, Any] = {"device": device, "words": words, "frames": cl.last}
        if dtype != "uint16":
            out["decoded"] = _decode_words(words, dtype, word_order)
        return out

    @tool
    def mc_write(connection: str, device: str, value: Any, unit: str = "word", timeout: float = 2.0) -> dict:
        """Batch write Mitsubishi devices with MC protocol (command 1401). CAUTION: writes change a
        running machine controller (outputs Y, relays M, data registers D...); confirm the device and
        value with the user before writing. value: a word or list of words (unit='word'), or true/false
        or a list of bits (unit='bit'). Some PLCs refuse writes in RUN unless 'enable online change' is
        set for the Ethernet port. Example: mc_write("tcp1","D100",[10,20]); mc_write("tcp1","M5",true,unit="bit")."""
        cl = _mc(connection, timeout)
        dev = mcp.parse_device(device, cl.series)
        vals = _as_list(value)
        conn(connection).note(f"MC write {device} = {vals}")
        if unit == "bit":
            cl.write_bits(dev, [bool(v) for v in vals])
        elif unit == "word":
            cl.write_words(dev, [int(v) for v in vals])
        else:
            raise ToolFailure("unit must be word or bit")
        return {"written": device, "values": vals, "frames": cl.last}

    @tool
    def mc_random_read(connection: str, words: list[str] | None = None, dwords: list[str] | None = None, timeout: float = 2.0) -> dict:
        """Read scattered word and double-word devices in one request (MC command 0403, 3E frame).
        Example: mc_random_read("tcp1", words=["D0","D100","SD203"], dwords=["D200"])."""
        cl = _mc(connection, timeout)
        r = cl.random_read([mcp.parse_device(d, cl.series) for d in words or []], [mcp.parse_device(d, cl.series) for d in dwords or []])
        return {**r, "frames": cl.last}

    @tool
    def mc_cpu_model(connection: str, timeout: float = 2.0) -> dict:
        """Read the CPU model name and code (MC command 0101, 3E frame), e.g. Q03UDVCPU, R04CPU, FX5U-32MR/ES."""
        cl = _mc(connection, timeout)
        return {**cl.cpu_model(), "frames": cl.last}

    def _mc_probe(host: str, ports: list[int], timeout: float) -> dict[str, Any]:
        tried = []
        for port in ports:
            for asc in (False, True):
                try:
                    c = _temp("tcp", host, port, timeout)
                except Exception as e:
                    tried.append({"port": port, "error": f"no TCP connection: {e}"})
                    break
                try:
                    cl = mcp.McClient(c, ascii=asc, timeout=timeout)
                    m = cl.cpu_model()
                    return {"found": True, "port": port, "ascii": asc, **m}
                except mcp.McError as e:
                    if e.code is not None:
                        # The PLC answered with an error: MC protocol is there.
                        return {"found": True, "port": port, "ascii": asc, "cpu_model_error": str(e)}
                    tried.append({"port": port, "ascii": asc, "error": str(e)})
                except ProtocolError as e:
                    tried.append({"port": port, "ascii": asc, "error": str(e)})
                finally:
                    _close(c)
        return {"found": False, "tried": tried}

    @tool
    def mc_identify(host: str, ports: list[int] | None = None, timeout: float = 1.0) -> dict:
        """Look for a Mitsubishi MC protocol (SLMP 3E, TCP) port at host and read the CPU model. The MC
        port number is configured in the PLC, so several are tried (default 5000, 5001, 5002, 5007,
        5010), each in binary and then ASCII code. Read-only. Example: mc_identify("192.168.3.39")."""
        return _mc_probe(host, ports or [5000, 5001, 5002, 5007, 5010], timeout)

    # ================================================================== Beckhoff ADS

    def _ads(connection: str, timeout: float) -> adsp.AdsClient:
        c = conn(connection)
        addr = ads_addrs.get(connection)
        if addr is None:
            host = c.transport.describe().get("host", "")
            addr = adsp.AmsAddr(adsp.netid_from_ip(host), adsp.PORT_TC3_PLC1, adsp.netid_from_ip(adsp.local_ip_for(host)))
            ads_addrs[connection] = addr
        return adsp.AdsClient(c, addr, timeout)

    @tool
    def ads_setup(connection: str, target_netid: str | None = None, target_port: int = 851, source_netid: str | None = None, source_port: int = 32905) -> dict:
        """Set the AMS addresses for an ADS connection (open_tcp(host, 48898)). Optional when defaults fit:
        target_netid = PLC IP + .1.1, target_port 851 (TwinCAT 3 PLC runtime 1; 801 for TwinCAT 2,
        10000 system service), source_netid = this PC's IP + .1.1.
        The PLC must have an ADS route for source_netid and this PC's IP, otherwise it drops the
        connection: add it in TwinCAT (SYSTEM > Routes > Static Routes, or the tray icon Router > Edit
        Routes on the CX/IPC) before using the ads_ tools. The target NetId is shown in the TwinCAT tray
        icon (Router > Change AMS NetId); it is not always IP + .1.1."""
        c = conn(connection)
        host = c.transport.describe().get("host", "")
        addr = adsp.AmsAddr(
            target_netid or adsp.netid_from_ip(host),
            target_port,
            source_netid or adsp.netid_from_ip(adsp.local_ip_for(host)),
            source_port,
        )
        adsp.parse_netid(addr.target_netid)
        adsp.parse_netid(addr.source_netid)
        ads_addrs[connection] = addr
        return {"target": f"{addr.target_netid}:{addr.target_port}", "source": f"{addr.source_netid}:{addr.source_port}", "route_needed": f"on the PLC: route to this PC's IP with AMS NetId {addr.source_netid}"}

    @tool
    def ads_device_info(connection: str, port: int | None = None, timeout: float = 2.0) -> dict:
        """ADS Read Device Info and Read State: device name and version (e.g. 'Plc30 App' 3.1.4024 on
        port 851, 'TwinCAT System' on 10000) and the ADS state (run, stop, config...). port overrides
        the AMS port for this call."""
        cl = _ads(connection, timeout)
        info = cl.device_info(port)
        try:
            info["state"] = cl.read_state(port)
        except ProtocolError as e:
            info["state"] = {"error": str(e)}
        return {**info, "frames": cl.last}

    @tool
    def ads_read_symbol(connection: str, name: str, plc_type: str | None = None, timeout: float = 2.0) -> dict:
        """Read a PLC variable by name through a symbol handle (0xF003 get handle, 0xF005 read, 0xF006
        release). name: full path, e.g. MAIN.nCounter, GVL.rTemperature, MAIN.aValues[3].
        plc_type: BOOL, BYTE, INT, UINT, DINT, UDINT, REAL, LREAL, STRING(80), TIME...; when omitted the
        type and size are looked up with symbol info (0xF009). Structures come back as hex.
        Example: ads_read_symbol("tcp1", "MAIN.nCounter")."""
        cl = _ads(connection, timeout)
        info = None
        if plc_type is None:
            info = cl.symbol_info(name)
            plc_type, size = info["type"], info["size"]
        else:
            t = plc_type.strip().upper()
            if t.startswith("STRING"):
                n = int(t[t.index("(") + 1 : t.index(")")]) if "(" in t else 80
                size = n + 1
            elif t in adsp.TYPES:
                size = adsp.TYPES[t][1]
            else:
                raise ToolFailure(f"unknown plc_type {plc_type!r}; omit it to look the type up in the PLC")
        raw = cl.read_by_name(name, size)
        out: dict[str, Any] = {"name": name, "type": plc_type, "value": adsp.decode_value(raw, plc_type), "bytes": raw.hex(" ")}
        if info:
            out["symbol"] = {k: info[k] for k in ("index_group", "index_offset", "size", "comment") if info.get(k) not in (None, "")}
        return out

    @tool
    def ads_write_symbol(connection: str, name: str, value: Any, plc_type: str | None = None, timeout: float = 2.0) -> dict:
        """Write a PLC variable by name (symbol handle). CAUTION: this changes a running machine
        controller's variables; confirm the variable and value with the user before writing.
        plc_type as in ads_read_symbol (looked up when omitted). Example: ads_write_symbol("tcp1",
        "MAIN.rSetpoint", 42.5)."""
        cl = _ads(connection, timeout)
        size = None
        if plc_type is None:
            info = cl.symbol_info(name)
            plc_type, size = info["type"], info["size"]
        data = adsp.encode_value(value, plc_type, size)
        conn(connection).note(f"ADS write {name} = {value!r}")
        cl.write_by_name(name, data)
        return {"written": name, "type": plc_type, "value": value, "bytes": data.hex(" ")}

    @tool
    def ads_read_raw(connection: str, index_group: int, index_offset: int, length: int, timeout: float = 2.0) -> dict:
        """ADS Read by index group / offset (hex result). Examples: 0x4020 = PLC %M memory (TwinCAT 2/3
        flag area), 0xF020/0xF030 = %I/%Q process image of the PLC task."""
        cl = _ads(connection, timeout)
        raw = cl.read(index_group, index_offset, length)
        return {"bytes": raw.hex(" "), "length": len(raw), "frames": cl.last}

    def _ads_probe(host: str, port: int, target_netid: str | None, timeout: float) -> dict[str, Any]:
        try:
            c = _temp("tcp", host, port, timeout)
        except Exception as e:
            return {"found": False, "error": f"cannot connect to {host}:{port}: {e}"}
        try:
            addr = adsp.AmsAddr(target_netid or adsp.netid_from_ip(host), adsp.PORT_SYSTEM, adsp.netid_from_ip(adsp.local_ip_for(host)))
            cl = adsp.AdsClient(c, addr, timeout)
            out: dict[str, Any] = {"target_netid": addr.target_netid, "source_netid": addr.source_netid}
            try:
                out["system"] = cl.device_info(adsp.PORT_SYSTEM)
            except adsp.AdsError as e:
                return {"found": True, "tcp_open": True, **out, "error": str(e)}
            out["found"] = True
            for p in (adsp.PORT_TC3_PLC1, adsp.PORT_TC2_PLC1):
                try:
                    out[f"port_{p}"] = {**cl.device_info(p), "state": cl.read_state(p)}
                    break
                except adsp.AdsError as e:
                    out[f"port_{p}"] = {"error": str(e)}
                    if not c.is_open:
                        break
            return out
        except ValueError as e:
            return {"found": False, "error": str(e)}
        finally:
            _close(c)

    @tool
    def ads_identify(host: str, port: int = 48898, target_netid: str | None = None, timeout: float = 1.5) -> dict:
        """Probe a Beckhoff TwinCAT system at host: AMS/TCP Read Device Info on the system service
        (10000) and on the PLC runtime (851, then 801), with read state. Needs an ADS route on the PLC
        for this PC (see ads_setup); without one the TCP port is open but the request is dropped, and
        the result says so. Read-only. Example: ads_identify("192.168.1.20")."""
        return _ads_probe(host, port, target_netid, timeout)

    # ================================================================== combined

    @tool
    def plc_identify(
        host: str,
        protocols: list[str] | None = None,
        s7_port: int = 102,
        fins_port: int = 9600,
        mc_ports: list[int] | None = None,
        ads_port: int = 48898,
        timeout: float = 1.0,
    ) -> dict:
        """Try every Ethernet PLC protocol against host and report which answer and what they say:
        Siemens S7 (TCP 102, SZL order number / module / state), Omron FINS (UDP then TCP 9600,
        controller data and status), Mitsubishi MC protocol (TCP 5000-5010, CPU model), Beckhoff ADS
        (TCP 48898, device info). All probes are read-only and use short timeouts; a full run takes a
        few seconds per protocol when nothing answers.
        protocols: subset of s7, fins, mc, ads (default all). Example: plc_identify("192.168.0.10")."""
        wanted = [p.lower() for p in (protocols or ["s7", "fins", "mc", "ads"])]
        unknown = set(wanted) - {"s7", "fins", "mc", "ads"}
        if unknown:
            raise ToolFailure(f"unknown protocols {sorted(unknown)}; use s7, fins, mc, ads")
        results: dict[str, Any] = {}
        t0 = time.monotonic()
        if "s7" in wanted:
            results["s7"] = _s7_probe(host, s7_port, [1, 2, 0], 0, timeout)
        if "fins" in wanted:
            results["fins"] = _fins_probe(host, fins_port, timeout, None)
        if "mc" in wanted:
            results["mc"] = _mc_probe(host, mc_ports or [5000, 5001, 5002, 5007, 5010], timeout)
        if "ads" in wanted:
            results["ads"] = _ads_probe(host, ads_port, None, timeout)
        found = [k for k, v in results.items() if v.get("found")]
        return {"host": host, "found": found, "results": results, "elapsed_s": round(time.monotonic() - t0, 2)}
