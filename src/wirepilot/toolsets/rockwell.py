"""Rockwell / Allen-Bradley tools: EtherNet/IP sessions, generic CIP, Logix tags, PCCC
(MicroLogix / SLC / PLC-5 over EtherNet/IP or DF1), DF1 serial link settings, and PowerFlex
drive parameters.

Per-connection protocol state (EtherNet/IP session handle, class 3 connection, DF1 settings)
is kept in `_state`, keyed by connection id. A connection that was closed and reopened gets a
fresh session automatically; a session the device dropped (status 0x64) is registered again.
"""

from __future__ import annotations

import struct
from typing import Any, Callable


def register(tool: Callable[..., Any], conn: Callable[[str], Any], manager: Any) -> None:
    from ..protocols import cip as cipm
    from ..protocols import df1 as df1m
    from ..protocols import enip as enipm
    from ..protocols import logix as logixm
    from ..protocols import pccc as pcccm
    from ..tools import ToolFailure
    from ..util import parse_data

    _state: dict[str, dict[str, Any]] = {}

    # ------------------------------------------------------------------ helpers

    def _st(cid: str) -> dict[str, Any]:
        c = conn(cid)
        st = _state.get(cid)
        if st is None or st["conn"] is not c:
            st = _state[cid] = {"conn": c, "session": None, "df1": None}
        return st

    def _session(cid: str, timeout: float = 3.0) -> "enipm.EnipSession":
        st = _st(cid)
        c = st["conn"]
        if c.transport.kind != "tcp":
            raise ToolFailure(f"{cid} is a {c.transport.kind} connection; EtherNet/IP needs open_tcp(host, 44818)")
        if st["session"] is None:
            st["session"] = enipm.EnipSession(c, timeout)
        st["session"].timeout = timeout
        return st["session"]

    def _cip(cid: str, route: str | None, timeout: float = 3.0) -> "cipm.CipClient":
        return cipm.CipClient(_session(cid, timeout), route or "", timeout)

    def _retry(cid: str, fn: Callable[[], Any]) -> Any:
        """Run fn; if the device says the session is invalid (it restarted or dropped us), register again once."""
        try:
            return fn()
        except enipm.EnipError as e:
            if e.status != 0x64:
                raise
            sess = _state[cid]["session"]
            sess.register()
            return fn()

    def _route_default(route: str | None, default: str) -> str:
        return default if route is None else route

    def _pccc(cid: str, route: str | None, timeout: float) -> "pcccm.PcccClient":
        st = _st(cid)
        c = st["conn"]
        if c.transport.kind == "tcp":
            return pcccm.PcccClient(pcccm.EnipPcccLink(_cip(cid, route, timeout)))
        if st["df1"] is None:
            st["df1"] = df1m.Df1Link(c)
        return pcccm.PcccClient(st["df1"])

    _DTYPES: dict[str, tuple[str, int]] = {
        "uint8": ("<B", 1), "usint": ("<B", 1), "int8": ("<b", 1), "sint": ("<b", 1),
        "uint16": ("<H", 2), "uint": ("<H", 2), "int16": ("<h", 2), "int": ("<h", 2),
        "uint32": ("<I", 4), "udint": ("<I", 4), "int32": ("<i", 4), "dint": ("<i", 4),
        "uint64": ("<Q", 8), "ulint": ("<Q", 8), "int64": ("<q", 8), "lint": ("<q", 8),
        "float32": ("<f", 4), "real": ("<f", 4), "float64": ("<d", 8), "lreal": ("<d", 8),
    }  # fmt: skip

    def _encode(value: Any, dtype: str) -> bytes:
        d = dtype.lower()
        if d == "hex":
            return parse_data(str(value), "hex")
        if d in ("short_string", "string"):
            raw = str(value).encode("latin-1")
            return (bytes([len(raw)]) if d == "short_string" else struct.pack("<H", len(raw))) + raw
        if d not in _DTYPES:
            raise ToolFailure(f"dtype {dtype!r} unknown; use hex, {', '.join(sorted(_DTYPES))}, short_string, string")
        fmt, _n = _DTYPES[d]
        try:
            return struct.pack(fmt, float(value) if fmt[-1] in "fd" else int(value, 0) if isinstance(value, str) else int(value))
        except struct.error as e:
            raise ToolFailure(f"value {value} does not fit {dtype}: {e}") from e

    def _decode(raw: bytes, dtype: str = "auto") -> Any:
        d = dtype.lower()
        if d == "hex":
            return raw.hex(" ")
        if d == "auto":
            if len(raw) in (1, 2, 4, 8):
                return int.from_bytes(raw, "little")
            return raw.hex(" ")
        if d == "short_string":
            return raw[1 : 1 + raw[0]].decode("latin-1") if raw else ""
        if d == "string":
            n = struct.unpack("<H", raw[:2])[0] if len(raw) >= 2 else 0
            return raw[2 : 2 + n].decode("latin-1")
        if d not in _DTYPES:
            raise ToolFailure(f"dtype {dtype!r} unknown; use auto, hex, {', '.join(sorted(_DTYPES))}, short_string, string")
        fmt, n = _DTYPES[d]
        vals = [struct.unpack(fmt, raw[i : i + n])[0] for i in range(0, len(raw) - n + 1, n)]
        return vals[0] if len(vals) == 1 else vals

    # ================================================================== EtherNet/IP

    @tool
    def enip_list_identity(connection: str, timeout: float = 2.0) -> dict:
        """EtherNet/IP ListIdentity on an open TCP connection (open_tcp(host, 44818) first). Returns vendor,
        device type, product code, revision, serial, product name and state of the device that owns the IP.
        No session needed. For devices behind a ControlLogix backplane use cip_identity with a route, or
        cip_scan_backplane. To find devices without knowing the IP use enip_discover (broadcast)."""
        s = _session(connection, timeout)
        return {"identity": s.list_identity(), "frames": s.last}

    @tool
    def enip_list_services(connection: str, timeout: float = 2.0) -> dict:
        """EtherNet/IP ListServices: confirms the device supports CIP explicit messaging over TCP
        (cip_over_tcp true) and class 0/1 I/O over UDP."""
        s = _session(connection, timeout)
        return {"services": s.list_services()}

    @tool
    def enip_session(connection: str, action: str = "status", timeout: float = 3.0) -> dict:
        """Manage the EtherNet/IP session on a TCP connection. action: status (default), register,
        unregister. Other enip_/cip_/logix_/pccc_/drive_ tools register automatically, so this is only
        needed to check the handle, or to unregister politely before close_connection (the device then
        closes the socket)."""
        s = _session(connection, timeout)
        if action == "register":
            s.register()
        elif action == "unregister":
            s.unregister()
        elif action != "status":
            raise ToolFailure("action must be status, register or unregister")
        out: dict[str, Any] = {"registered": s.registered, "session_handle": f"0x{s.session:08X}" if s.session else None}
        if s.connected:
            out["class3_connection"] = {"o_t_id": f"0x{s.connected['o_t_id']:08X}", "route": cipm.route_text(s.connected["route"]), "size": s.connected["size"]}
        return out

    # ================================================================== generic CIP

    @tool
    def cip_identity(connection: str, route: str = "", timeout: float = 3.0) -> dict:
        """Read the CIP Identity object (class 1, instance 1, Get_Attributes_All) of the device at the end of
        `route`: vendor, device type, product code, revision, serial, product name, status bits.
        route: "" = the device owning the IP (EN2T module, CompactLogix, Micro800, drive); "1,0" = backplane
        slot 0 behind a 1756-EN2T/ENBT (the ControlLogix CPU is usually in slot 0); "1,3" = slot 3.
        Example: cip_identity(conn, "1,0") -> {"product_name": "1756-L83E/B", ...}."""
        cl = _cip(connection, route, timeout)
        ident = _retry(connection, cl.identity)
        return {"route": route or "(none)", **ident, "frames": cl.last}

    @tool
    def cip_scan_backplane(connection: str, slots: int = 17, port: int = 1, timeout: float = 1.5) -> dict:
        """Find which modules sit in which ControlLogix chassis slot: reads the Identity of backplane
        slot 0..slots-1 through the EtherNet/IP module you are connected to (1756-EN2T/ENBT/EN2TR).
        Use it to learn the CPU slot for logix_* routes ("1,<slot>"). Empty slots report an error."""
        found = []
        for slot in range(slots):
            cl = _cip(connection, f"{port},{slot}", timeout)
            try:
                ident = _retry(connection, cl.identity)
                found.append({"slot": slot, "product_name": ident["product_name"], "device_type": ident["device_type"], "revision": ident["revision"], "serial": ident["serial"]})
            except (cipm.CipError, enipm.EnipError) as e:
                found.append({"slot": slot, "empty_or_error": str(e)[:160]})
        cpus = [f["slot"] for f in found if "programmable logic controller" in f.get("device_type", "")]
        return {"modules": found, "controller_slots": cpus, "route_hint": f"use route '{port},{cpus[0]}' for logix_* tools" if cpus else "no controller found on this backplane"}

    @tool
    def cip_get_attribute(connection: str, class_id: int, instance: int = 1, attribute: int | None = None, route: str = "", dtype: str = "auto", timeout: float = 3.0) -> dict:
        """Read any CIP attribute: Get_Attribute_Single (0x0E) of class/instance/attribute, or
        Get_Attributes_All (0x01) when attribute is omitted. Numbers are integers (class 0xF5 = 245).
        dtype decodes the bytes: auto (integer if 1/2/4/8 bytes, else hex), hex, uint8..uint64, int8..int64,
        float32, float64, short_string, string.
        Examples: TCP/IP object IP config: class_id=0xF5 instance=1 attribute=5; Ethernet link speed:
        class_id=0xF6 instance=1 attribute=1; Identity serial: class_id=1 instance=1 attribute=6 dtype=uint32."""
        cl = _cip(connection, route, timeout)
        if attribute is None:
            data = _retry(connection, lambda: cl.get_attributes_all(class_id, instance))
        else:
            data = _retry(connection, lambda: cl.get_attribute_single(class_id, instance, attribute))
        return {"class": f"0x{class_id:02X} {cipm.CLASSES.get(class_id, '')}".strip(), "instance": instance, "attribute": attribute, "raw": data.hex(" "), "value": _decode(data, dtype), "frames": cl.last}

    @tool
    def cip_set_attribute(connection: str, class_id: int, instance: int, attribute: int, value: str, dtype: str = "hex", route: str = "", timeout: float = 3.0) -> dict:
        """Write any CIP attribute with Set_Attribute_Single (0x10). value is hex bytes when dtype="hex"
        ("01 00"), otherwise a number/text encoded as dtype (uint8..uint64, int8..int64, float32, float64,
        short_string, string). CAUTION: this changes the device (IP settings, drive parameters, ...);
        confirm with the user first."""
        cl = _cip(connection, route, timeout)
        payload = _encode(value, dtype)
        _retry(connection, lambda: cl.set_attribute_single(class_id, instance, attribute, payload))
        return {"ok": True, "class": f"0x{class_id:02X}", "instance": instance, "attribute": attribute, "written": payload.hex(" "), "frames": cl.last}

    @tool
    def cip_request(connection: str, service: int, path: str, data: str = "", route: str = "", timeout: float = 3.0) -> dict:
        """Send any CIP request and return the raw reply with its status decoded (errors are returned,
        not raised). service: e.g. 0x0E (14) Get_Attribute_Single, 0x01 Get_Attributes_All, 0x4C Read Tag.
        path: "class/instance[/attribute]" with numbers ("1/1", "0x0F/41/1") or a hex EPATH ("20 01 24 01").
        data: hex request data. route: "" direct, "1,<slot>" through a ControlLogix backplane."""
        cl = _cip(connection, route, timeout)
        p = cipm.parse_path_spec(path)
        rep = _retry(connection, lambda: cl.send(cipm.request(service, p, parse_data(data, "hex") if data else b"")))
        return {**rep.to_dict(), "frames": cl.last}

    @tool
    def cip_connect(connection: str, route: str = "", connection_size: int = 500, timeout: float = 3.0) -> dict:
        """Open a class 3 (connected explicit messaging) CIP connection with Forward Open along `route`
        (Large Forward Open when connection_size > 511, e.g. 4002 for 1756-L7x/L8x). While open, requests
        with the same route use it (faster, bigger packets); other routes stay unconnected. Unconnected
        messaging works without this. Close with cip_disconnect. Errors such as 0x01/0x0113 mean the
        target is out of connections."""
        cl = _cip(connection, route, timeout)
        return _retry(connection, lambda: cl.forward_open(connection_size=connection_size))

    @tool
    def cip_disconnect(connection: str, timeout: float = 3.0) -> dict:
        """Close the class 3 connection opened by cip_connect (Forward Close)."""
        s = _session(connection, timeout)
        cl = cipm.CipClient(s, s.connected["route"] if s.connected else b"", timeout)
        return cl.forward_close()

    # ================================================================== Logix

    @tool
    def logix_read(connection: str, tag: str, count: int = 1, route: str | None = None, timeout: float = 3.0) -> dict:
        """Read a ControlLogix / CompactLogix / Micro800 tag by name.
        tag: "Counter", "Recipe[3]", "Recipe[3].Temp", "Matrix[1,2]", "Program:MainProgram.Speed",
        "Status.5" (bit 5 of an integer). count: number of array elements starting at the given index
        (large arrays are read with Read Tag Fragmented automatically).
        route: "1,0" (default: backplane slot 0) for ControlLogix/CompactLogix; "1,<slot>" if the CPU is in
        another slot (cip_scan_backplane finds it); "" for Micro800 (no backplane).
        Returns the value(s) decoded by type (BOOL, SINT, INT, DINT, LINT, REAL, LREAL, unsigned types,
        DWORD with bits, STRING); structures (UDTs) come back as raw bytes with their structure handle.
        BOOL arrays are DWORD arrays inside the controller: for element n read index n//32 and take
        bit n%32 of the result (shown in 'bits')."""
        cl = _cip(connection, _route_default(route, "1,0"), timeout)
        lx = logixm.LogixClient(cl)
        out = _retry(connection, lambda: lx.read(tag, count))
        return {**out, "frames": cl.last}

    @tool
    def logix_read_many(connection: str, tags: list[str], route: str | None = None, timeout: float = 3.0) -> dict:
        """Read several Logix tags (one element each) in Multiple Service Packets: fewer round trips than
        calling logix_read repeatedly. Tags that fail come back with an 'error' entry; the rest still read.
        route as in logix_read ("1,0" default, "" for Micro800)."""
        cl = _cip(connection, _route_default(route, "1,0"), timeout)
        lx = logixm.LogixClient(cl)
        return {"results": _retry(connection, lambda: lx.read_many(tags))}

    @tool
    def logix_write(connection: str, tag: str, value: Any, data_type: str | None = None, route: str | None = None, structure_handle: int | None = None, timeout: float = 3.0) -> dict:
        """Write a Logix tag. value: a number, true/false, text (STRING), or a list for consecutive array
        elements starting at the index in `tag`. data_type (DINT, REAL, BOOL, INT, SINT, LINT, STRING, ...)
        is optional: when omitted the tag is read first to learn its type. "Tag.5" sets one bit of an
        integer with Read-Modify-Write (other bits untouched). Structures: pass the raw hex from logix_read
        and structure_handle. route as in logix_read.
        CAUTION: writes change a running machine; confirm with the user. Tags with External Access
        Read Only fail with privilege violation (0x0F)."""
        cl = _cip(connection, _route_default(route, "1,0"), timeout)
        lx = logixm.LogixClient(cl)
        values = value if isinstance(value, list) else [value]
        out = _retry(connection, lambda: lx.write(tag, values, data_type, structure_handle))
        return {**out, "frames": cl.last}

    @tool
    def logix_tag_list(connection: str, route: str | None = None, program: str | None = None, include_programs: bool = True, include_system: bool = False, details: bool = False, limit: int = 3000, timeout: float = 5.0) -> dict:
        """List the tags in a Logix controller (Symbol object 0x6B, Get_Instance_Attribute_List): name,
        type (atomic name or STRUCT(template n)), array dimension count. program: list only that program's
        tags ("MainProgram"); otherwise controller-scoped tags plus, with include_programs, every program's
        tags named "Program:<prog>.<tag>" (ready to pass to logix_read). include_system adds __ and
        Map:/Task:/Cxn: objects. details adds element size and array dimensions (not every controller
        supports these attributes). route as in logix_read."""
        cl = _cip(connection, _route_default(route, "1,0"), timeout)
        lx = logixm.LogixClient(cl)
        raw = _retry(connection, lambda: lx.tag_list(program, details))
        tags: list[dict[str, Any]] = []
        programs: list[str] = []
        io: list[str] = []
        for t in raw:
            kind = logixm.classify_symbol(t["name"])
            if kind == "program":
                programs.append(t["name"])
                continue
            if kind == "system" and not include_system:
                continue
            if t.get("system") and not include_system:
                continue
            if kind == "io":
                io.append(t["name"])
            name = f"Program:{program.removeprefix('Program:')}.{t['name']}" if program else t["name"]
            tags.append({"name": name, "type": t["type"], "dimensions": t["dimensions"], **({k: t[k] for k in ("element_size", "array_dims") if k in t})})
        if include_programs and not program:
            for p in programs:
                pname = p.removeprefix("Program:")
                try:
                    for t in _retry(connection, lambda: lx.tag_list(pname, details)):
                        if logixm.classify_symbol(t["name"]) != "tag" and not include_system:
                            continue
                        tags.append({"name": f"Program:{pname}.{t['name']}", "type": t["type"], "dimensions": t["dimensions"]})
                except cipm.CipError as e:
                    tags.append({"name": f"Program:{pname}", "error": str(e)})
        total = len(tags)
        return {"count": total, "programs": [p.removeprefix("Program:") for p in programs], "io_tags": io, "tags": tags[:limit], **({"truncated": True} if total > limit else {})}

    # ================================================================== PCCC (MicroLogix / SLC / PLC-5)

    @tool
    def pccc_read(connection: str, address: str, count: int = 1, plc5: bool = False, route: str = "", timeout: float = 3.0) -> dict:
        """Read MicroLogix / SLC 500 / PLC-5 data-table addresses with PCCC. Works on a TCP connection
        (EtherNet/IP port 44818: MicroLogix 1100/1400, SLC 5/05, PLC-5E, 1761-NET-ENI) or a serial connection
        (DF1, see df1_configure; default full duplex, CRC, node 1).
        address: N7:0, F8:3, B3:0/5, B3/21, T4:0 (whole timer: EN/TT/DN/PRE/ACC), T4:0.ACC, T4:0/DN,
        C5:0.PRE, R6:0.POS, S:1, S:1/5, I:0, I:0.1/3, O:0/2, ST9:0 (string), L10:0 (MicroLogix long),
        A11:0. count: consecutive elements. plc5: use PLC-5 typed read (0x68) instead of the SLC typed
        logical read (0xA2). route: "" direct; for a PLC-5/SLC behind a ControlLogix backplane or DHRIO,
        the CIP route to it."""
        cl = _pccc(connection, route, timeout)
        fn = lambda: cl.read(address, count, plc5)  # noqa: E731
        out = _retry(connection, fn) if conn(connection).transport.kind == "tcp" else fn()
        return {**out, "frames": cl.last}

    @tool
    def pccc_write(connection: str, address: str, value: Any, plc5: bool = False, route: str = "", timeout: float = 3.0) -> dict:
        """Write MicroLogix / SLC / PLC-5 data-table addresses (TCP EtherNet/IP or serial DF1, as pccc_read).
        value: number, list for consecutive elements, text for ST strings, true/false for a bit address
        (B3:0/5, N7:0/3, T4:0/EN: written with a masked write so other bits stay). Timers/counters: write a
        member (T4:0.PRE), not the whole element.
        CAUTION: changes a running machine; confirm with the user. Fails with 'processor is in program mode'
        style errors when the processor or keyswitch forbids it."""
        cl = _pccc(connection, route, timeout)
        values = value if isinstance(value, list) else [value]
        fn = lambda: cl.write(address, values, plc5)  # noqa: E731
        out = _retry(connection, fn) if conn(connection).transport.kind == "tcp" else fn()
        return {**out, "frames": cl.last}

    @tool
    def pccc_diagnostic_status(connection: str, route: str = "", timeout: float = 3.0) -> dict:
        """Ask a MicroLogix / SLC / PLC-5 to identify itself (PCCC diagnostic status, CMD 0x06 FNC 0x03).
        Returns the raw reply and its printable text (catalog number / series, e.g. 1763-L16BWA). Works over
        EtherNet/IP or DF1. A reply proves the link and the PCCC path work."""
        cl = _pccc(connection, route, timeout)
        fn = cl.diagnostic_status
        out = _retry(connection, fn) if conn(connection).transport.kind == "tcp" else fn()
        return {**out, "frames": cl.last}

    @tool
    def pccc_command(connection: str, cmd: int, fnc: int | None = None, data: str = "", route: str = "", timeout: float = 3.0) -> dict:
        """Send any PCCC command (CMD, optional FNC, hex data; STS and TNS are added) and return the reply
        data. For commands not covered by pccc_read/pccc_write, e.g. CMD 0x0F FNC 0x80 change mode
        (CAUTION), CMD 0x06 FNC 0x00 echo. Over TCP (Execute PCCC) or DF1 like pccc_read."""
        cl = _pccc(connection, route, timeout)
        payload = parse_data(data, "hex") if data else b""
        fn = lambda: cl.execute(cmd, fnc, payload)  # noqa: E731
        rep = _retry(connection, fn) if conn(connection).transport.kind == "tcp" else fn()
        return {"reply_data": rep.hex(" "), "frames": cl.last}

    # ================================================================== DF1

    @tool
    def df1_configure(
        connection: str,
        duplex: str = "full",
        checksum: str = "crc",
        dst: int = 1,
        src: int = 0,
        station: int | None = None,
        ack_timeout: float = 0.5,
        reply_timeout: float = 3.0,
        retries: int = 3,
        baudrate: int | None = None,
        framing: str | None = None,
    ) -> dict:
        """Set the DF1 link used by pccc_* tools on a serial connection (open_serial first).
        duplex: full (point-to-point; MicroLogix/SLC channel 0 default) or half (we poll a half-duplex slave).
        checksum: crc (default) or bcc, must match the processor's channel setting.
        dst: processor node address (MicroLogix default 1); src: our node (0); station: half-duplex slave
        address (defaults to dst). baudrate/framing optionally change the port (MicroLogix default 19200 8N1).
        Returns the settings and link counters (NAKs, ENQs, retransmits, bad checks, duplicates)."""
        st = _st(connection)
        c = st["conn"]
        if c.transport.kind == "tcp":
            raise ToolFailure("DF1 is for serial connections; on TCP use pccc_* directly (EtherNet/IP Execute PCCC)")
        if baudrate or framing:
            c.transport.configure(baudrate=baudrate, framing=framing)
            c.echo = None
        st["df1"] = df1m.Df1Link(c, dst=dst, src=src, checksum=checksum, duplex=duplex, station=station, ack_timeout=ack_timeout, reply_timeout=reply_timeout, retries=retries)
        c.note(f"DF1 {duplex} duplex, {checksum.upper()}, dst {dst}, src {src}")
        return {"settings": st["df1"].settings(), "line": c.transport.describe()}

    @tool
    def df1_echo(connection: str, text: str = "wirepilot") -> dict:
        """DF1 link test: sends a PCCC echo (CMD 0x06 FNC 0x00) and checks the processor returns the same
        bytes. Also returns link counters. If it times out with no ACK: wrong port, baud, parity, cable
        (PC to MicroLogix/SLC DB9 needs a null-modem cable, e.g. 1761-CBL-PM02 for MicroLogix mini-DIN),
        or checksum setting; many NAKs: CRC/BCC mismatch."""
        st = _st(connection)
        if st["conn"].transport.kind == "tcp":
            raise ToolFailure("df1_echo is for serial connections")
        if st["df1"] is None:
            st["df1"] = df1m.Df1Link(st["conn"])
        cl = pcccm.PcccClient(st["df1"])
        try:
            r = cl.echo(text.encode("latin-1"))
        finally:
            stats = dict(st["df1"].stats)
        return {**r, "settings": st["df1"].settings(), "stats": stats, "frames": {**cl.last, **st["df1"].last}}

    # ================================================================== drives

    _DRIVE_OBJECTS = {"parameter": (0x0F, 1), "dpi": (0x93, 9)}

    @tool
    def drive_param_read(connection: str, parameter: int, object: str = "parameter", attribute: int | None = None, dtype: str = "auto", details: bool = True, route: str = "", timeout: float = 3.0) -> dict:
        """Read a drive parameter over EtherNet/IP (PowerFlex 525/755/753 embedded or 20-COMM-E/25-COMM-E2).
        object: "parameter" = CIP Parameter object class 0x0F, instance = parameter number, attribute 1
        (value); "dpi" = DPI Parameter object class 0x93 (PowerFlex 7-class/750 and 520 series), attribute 9
        by default. attribute overrides the attribute number. With details (Parameter object only) also
        reads name (attr 7), units (8), data type (5) and decimal precision (21) and returns a scaled value.
        route: "" for a drive with its own IP; through a ControlLogix backplane give the route.
        Unverified: the DPI attribute numbers and which object a given drive firmware supports; if 0x0F
        fails with 0x05/0x16 try object="dpi" and vice versa."""
        if object not in _DRIVE_OBJECTS:
            raise ToolFailure("object must be 'parameter' or 'dpi'")
        cls, default_attr = _DRIVE_OBJECTS[object]
        attr = default_attr if attribute is None else attribute
        cl = _cip(connection, route, timeout)
        raw = _retry(connection, lambda: cl.get_attribute_single(cls, parameter, attr))
        out: dict[str, Any] = {"parameter": parameter, "object": f"0x{cls:02X} {cipm.CLASSES[cls]}", "attribute": attr, "raw": raw.hex(" ")}
        type_code = None
        if details and cls == 0x0F:
            info: dict[str, Any] = {}
            for a, key in ((7, "name"), (8, "units"), (5, "data_type"), (21, "decimal_precision")):
                try:
                    d = cl.get_attribute_single(cls, parameter, a)
                except cipm.CipError:
                    continue
                if key in ("name", "units"):
                    info[key] = d[1 : 1 + d[0]].decode("latin-1", "replace") if d else ""
                elif d:
                    info[key] = d[0]
            if "data_type" in info:
                type_code = info["data_type"]
                info["data_type"] = f"0x{type_code:02X} {logixm.ATOMIC.get(type_code, ('?',))[0]}"
            out.update(info)
        if dtype == "auto" and type_code in logixm.ATOMIC:
            name, fmt, n = logixm.ATOMIC[type_code]
            value = struct.unpack(fmt, raw[:n])[0] if len(raw) >= n else raw.hex(" ")
        elif dtype == "auto" and len(raw) == 2:
            value = struct.unpack("<H", raw)[0]
        else:
            value = _decode(raw, dtype)
        out["value"] = value
        dp = out.get("decimal_precision")
        if isinstance(value, (int, float)) and dp:
            out["scaled_value"] = value / (10**dp)
        out["frames"] = cl.last
        return out

    @tool
    def drive_param_write(connection: str, parameter: int, value: str, dtype: str = "uint16", object: str = "parameter", attribute: int | None = None, route: str = "", timeout: float = 3.0) -> dict:
        """Write a drive parameter over EtherNet/IP (Set_Attribute_Single). value is the raw integer the drive
        stores (scaled by its decimal places: 60.00 Hz with 2 decimals is 6000). dtype: uint16 (most PowerFlex
        parameters), int16, uint32, int32, float32. object/attribute as in drive_param_read.
        CAUTION: changes the drive's behaviour and may start/stop a motor (speed reference, start source,
        accel/decel). Confirm with the user. Parameter object attribute 1 writes go to non-volatile memory on
        many drives: avoid writing in a loop (EEPROM wear); use the DPI object's RAM attribute for frequent
        writes (attribute number per the drive's communication manual; unverified here)."""
        if object not in _DRIVE_OBJECTS:
            raise ToolFailure("object must be 'parameter' or 'dpi'")
        cls, default_attr = _DRIVE_OBJECTS[object]
        attr = default_attr if attribute is None else attribute
        cl = _cip(connection, route, timeout)
        payload = _encode(value, dtype)
        _retry(connection, lambda: cl.set_attribute_single(cls, parameter, attr, payload))
        return {"ok": True, "parameter": parameter, "object": f"0x{cls:02X} {cipm.CLASSES[cls]}", "attribute": attr, "written": payload.hex(" "), "frames": cl.last}
