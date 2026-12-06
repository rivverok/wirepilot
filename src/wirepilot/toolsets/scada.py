"""Utility SCADA, building automation and network management tools:
DNP3, IEC 60870-5-104 / -101 / -103, BACnet/IP, BACnet MS/TP, SNMP v1/v2c, KNXnet/IP discovery.

Session tools take a connection id from open_tcp / open_udp / open_serial. Per-connection
protocol state (DNP3 addresses and sequence numbers, IEC 104 N(S)/N(R), FT1.2 FCB, BACnet
invoke ids, SNMP request ids) is kept here, keyed by connection id.
"""

from __future__ import annotations

from typing import Any, Callable

from ..protocols import ProtocolError, bacnet, dnp3, iec101, iec104, knx, mstp, snmp


def register(tool: Callable[..., Any], conn: Callable[[str], Any], manager: Any) -> None:
    from ..tools import ToolFailure
    from ..util import parse_data

    state: dict[str, dict[str, Any]] = {}

    def _slot(cid: str) -> tuple[Any, dict[str, Any]]:
        c = conn(cid)
        s = state.get(cid)
        if s is None or s.get("_conn") is not c:
            s = state[cid] = {"_conn": c}
        return c, s

    def _need_stream(c: Any, what: str) -> None:
        if c.transport.framed and c.transport.kind != "udp":
            raise ToolFailure(f"{what} needs a TCP, UDP or serial connection, not {c.transport.kind}")

    def _need_udp(c: Any, what: str, port: int) -> None:
        if c.transport.kind != "udp":
            raise ToolFailure(f"{what} runs over UDP: open the connection with open_udp(host, {port})")

    # ================================================================== DNP3

    def _dnp3(cid: str) -> dnp3.Dnp3Master:
        c, s = _slot(cid)
        _need_stream(c, "DNP3")
        m = s.get("dnp3")
        if m is None:
            m = s["dnp3"] = dnp3.Dnp3Master(c)
        return m

    def _dnp3_result(m: dnp3.Dnp3Master, frags: list[dict], extra: dict | None = None, trace: bool = False) -> dict:
        out: dict[str, Any] = {"master": m.master, "outstation": m.outstation, "fragments": len(frags)}
        if frags:
            out["iin"] = frags[-1].get("iin")
        out["points"] = dnp3.collect_points(frags)
        notes = [f["note"] for f in frags if f.get("note")] + [f["incomplete"] for f in frags if f.get("incomplete")]
        if notes:
            out["notes"] = notes
        if m.problems:
            out["link_problems"] = m.problems[-10:]
            m.problems.clear()
        if m.unsolicited:
            out["unsolicited_waiting"] = len(m.unsolicited)
        if extra:
            out.update(extra)
        if trace:
            out["frames"] = m.trace[-20:]
        return out

    @tool
    def dnp3_configure(connection: str, master: int = 1, outstation: int = 10, link_confirmed: bool = False, timeout: float = 3.0) -> dict:
        """Set the DNP3 addresses used on a connection (TCP to port 20000, UDP 20000, or serial RS-232/485).
        master: our (master/client) link address, default 1. outstation: the device's address, default 10
        (SEL relays often 1 or 10; RTUs vary; find it with dnp3_scan).
        link_confirmed: use link-layer RESET + CONFIRMED_USER_DATA (only some serial outstations need it).
        The outstation must be configured to accept this master address. Other dnp3_* tools use these settings."""
        c, s = _slot(connection)
        _need_stream(c, "DNP3")
        s["dnp3"] = dnp3.Dnp3Master(c, master, outstation, timeout, link_confirmed)
        return {"connection": connection, "master": master, "outstation": outstation, "link_confirmed": link_confirmed, "timeout": timeout}

    @tool
    def dnp3_link_status(connection: str, outstation: int | None = None, timeout: float = 2.0) -> dict:
        """Send a DNP3 link-layer REQUEST_LINK_STATUS (no application data, harmless). An answer proves the
        wiring/port, baud rate and outstation address are right even if the application layer refuses us."""
        m = _dnp3(connection)
        m.trace = []
        r = m.link_status(outstation, timeout)
        if r is None:
            raise ToolFailure(f"no LINK_STATUS from address {outstation if outstation is not None else m.outstation} within {timeout}s: check address (dnp3_scan), port 20000 or baud rate, and wiring")
        return {"answered": True, **r, "frames": m.trace}

    @tool
    def dnp3_scan(connection: str, first: int = 0, last: int = 100, timeout: float = 0.3, stop_on_first: bool = False) -> dict:
        """Find DNP3 outstation addresses by sending REQUEST_LINK_STATUS to each address in first..last
        (link layer only, does not change anything). On TCP usually one address answers; on an RS-485
        multidrop line several may. Addresses 0..65519 are valid; 65520+ are reserved/broadcast."""
        m = _dnp3(connection)
        if last - first > 2000:
            raise ToolFailure("scan at most 2000 addresses per call")
        found = []
        for a in range(first, last + 1):
            r = m.link_status(a, timeout)
            if r:
                found.append(r["address"])
                if stop_on_first:
                    break
        out: dict[str, Any] = {"master": m.master, "answered": found}
        if found and m.outstation not in found:
            out["hint"] = f"call dnp3_configure(connection, outstation={found[0]}) to use it"
        if not found:
            out["hint"] = "nothing answered: wrong port/baud, the outstation filters by master address (try master=3 or 100 in dnp3_configure), or DNP3 is disabled on the device"
        return out

    @tool
    def dnp3_integrity_poll(connection: str, classes: list[int] | None = None, timeout: float | None = None, show_frames: bool = False) -> dict:
        """Read all data from a DNP3 outstation: READ class 1, 2, 3 events then class 0 static data (integrity
        poll). Returns points grouped as binary_inputs, analog_inputs, counters, binary_outputs, analog_outputs,
        events, each with index, value, flags (ONLINE, COMM_LOST, ...) and times. classes: e.g. [0] for static
        data only or [1,2,3] for events only. IIN bits (DEVICE_RESTART, NEED_TIME, ...) come with hints.
        Read-only. Example: dnp3_integrity_poll("tcp1")."""
        m = _dnp3(connection)
        cls = [1, 2, 3, 0] if classes is None else classes
        frags = m.request(1, dnp3.read_class_objects(cls), timeout)
        return _dnp3_result(m, frags, {"classes": cls}, show_frames)

    @tool
    def dnp3_read(connection: str, group: int, variation: int = 0, start: int | None = None, stop: int | None = None, timeout: float | None = None, show_frames: bool = False) -> dict:
        """READ specific DNP3 objects. group/variation e.g. 30/0 analog inputs (any variation), 30/5 floats,
        1/2 binary inputs with flags, 20/1 counters, 10/2 binary output status, 40/1 analog output status,
        50/1 time, 80/1 IIN. start/stop limit the point range (omit for all points). Read-only."""
        m = _dnp3(connection)
        frags = m.request(1, dnp3.read_range_objects(group, variation, start, stop), timeout)
        return _dnp3_result(m, frags, {"request": f"g{group}v{variation}"}, show_frames)

    @tool
    def dnp3_operate_binary(
        connection: str,
        index: int,
        action: str = "latch_on",
        mode: str = "select_operate",
        on_ms: int = 1000,
        off_ms: int = 0,
        count: int = 1,
        timeout: float | None = None,
    ) -> dict:
        """CHANGES A REAL OUTPUT (breaker, relay, pump). Confirm with the user first. Sends a Control Relay Output
        Block (g12v1) to binary output `index`. action: latch_on, latch_off, pulse_on, pulse_off, trip, close,
        or a numeric control code. mode: select_operate (SELECT then OPERATE, the normal safe way), direct
        (DIRECT_OPERATE), direct_no_ack (DIRECT_OPERATE_NR, no response). on_ms/off_ms/count shape pulses.
        Returns the outstation's status per step (SUCCESS, LOCAL, NOT_SUPPORTED, ...)."""
        m = _dnp3(connection)
        objs = dnp3.crob_objects(index, action, on_ms, off_ms, count)
        return _dnp3_command(m, objs, mode, timeout, f"CROB {action} on binary output {index}")

    @tool
    def dnp3_operate_analog(connection: str, index: int, value: float, variation: int = 0, mode: str = "select_operate", timeout: float | None = None) -> dict:
        """CHANGES A REAL SETPOINT/OUTPUT. Confirm with the user first. Analog output command (g41) to point
        `index`. variation 1 int32, 2 int16, 3 float32, 4 float64, 0 = choose from the value. mode as in
        dnp3_operate_binary."""
        m = _dnp3(connection)
        objs = dnp3.analog_output_objects(index, value, variation)
        return _dnp3_command(m, objs, mode, timeout, f"analog output {index} = {value}")

    def _dnp3_command(m: dnp3.Dnp3Master, objs: bytes, mode: str, timeout: float | None, what: str) -> dict:
        m.conn.note(f"DNP3 command: {what} ({mode})")
        steps = []
        if mode == "select_operate":
            sel = m.request(3, objs, timeout)
            steps.append({"step": "SELECT", "points": dnp3.check_command_response(sel)})
            op = m.request(4, objs, timeout)
            steps.append({"step": "OPERATE", "points": dnp3.check_command_response(op)})
        elif mode == "direct":
            op = m.request(5, objs, timeout)
            steps.append({"step": "DIRECT_OPERATE", "points": dnp3.check_command_response(op)})
        elif mode == "direct_no_ack":
            m.request(6, objs, timeout, expect_response=False)
            steps.append({"step": "DIRECT_OPERATE_NR", "note": "no response by design; read the output status to check"})
        else:
            raise ToolFailure("mode must be select_operate, direct or direct_no_ack")
        return {"command": what, "mode": mode, "ok": True, "steps": steps, "frames": m.trace[-10:]}

    @tool
    def dnp3_unsolicited(connection: str, enable: bool, classes: list[int] | None = None, timeout: float | None = None) -> dict:
        """Enable or disable unsolicited reporting of event classes (default 1, 2, 3) on the outstation.
        After enabling, use dnp3_listen to collect the reports (they are confirmed automatically).
        Changes outstation behaviour for this master only; disable again when done."""
        m = _dnp3(connection)
        cls = classes or [1, 2, 3]
        frags = m.request(20 if enable else 21, dnp3.unsolicited_objects(cls), timeout)
        return _dnp3_result(m, frags, {"unsolicited": "enabled" if enable else "disabled", "classes": cls})

    @tool
    def dnp3_listen(connection: str, seconds: float = 5.0) -> dict:
        """Wait and collect unsolicited responses from the outstation (confirming each), plus any that
        arrived since the last call. Answers link-status keep-alives meanwhile."""
        m = _dnp3(connection)
        msgs = m.listen(seconds)
        return {"unsolicited": len(msgs), "points": dnp3.collect_points(msgs), "iin": msgs[-1].get("iin") if msgs else None}

    @tool
    def dnp3_time_sync(connection: str, method: str = "auto", timeout: float | None = None) -> dict:
        """Set the outstation clock to this computer's UTC time. method: lan (RECORD_CURRENT_TIME then WRITE
        g50v3, for TCP/UDP), nonlan (DELAY_MEASURE then WRITE g50v1 with the measured delay, for serial),
        auto picks by connection type. Clears the NEED_TIME IIN bit."""
        import time as _t

        m = _dnp3(connection)
        if method == "auto":
            method = "nonlan" if m.conn.transport.kind in ("serial", "sim") else "lan"
        if method == "lan":
            m.request(24, b"", timeout)
            t_ms = int(_t.time() * 1000)
            frags = m.request(2, dnp3.last_recorded_time_objects(t_ms), timeout)
            extra = {"method": "lan", "time_written": dnp3.time48_to_iso(t_ms)}
        elif method == "nonlan":
            t0 = _t.monotonic()
            delay = m.delay_measure()
            rtt = (_t.monotonic() - t0) * 1000
            prop = max(0, (rtt - delay) / 2)
            t_ms = int(_t.time() * 1000 + prop)
            frags = m.request(2, dnp3.time_write_objects(t_ms), timeout)
            extra = {"method": "nonlan", "outstation_delay_ms": delay, "propagation_ms": round(prop, 1), "time_written": dnp3.time48_to_iso(t_ms)}
        else:
            raise ToolFailure("method must be auto, lan or nonlan")
        return _dnp3_result(m, frags, extra)

    @tool
    def dnp3_clear_restart(connection: str, timeout: float | None = None) -> dict:
        """Clear the DEVICE_RESTART IIN bit (WRITE g80v1 index 7 = 0), as a master normally does after the
        outstation restarts. Harmless."""
        m = _dnp3(connection)
        frags = m.request(2, dnp3.clear_restart_objects(), timeout)
        return _dnp3_result(m, frags)

    @tool
    def dnp3_request(connection: str, function: int, objects: str = "", timeout: float | None = None) -> dict:
        """Send any DNP3 application request: function code (1 READ, 2 WRITE, 3 SELECT, 4 OPERATE, 5 DIRECT_OPERATE,
        13 COLD_RESTART, 14 WARM_RESTART, 20/21 unsolicited, 23 DELAY_MEASURE ...) and object headers + data
        as hex (e.g. "3C 02 06" = class 1 data). Link/transport framing and sequence numbers are added.
        Functions 2-6 and 13-18 can change the outstation: confirm with the user first."""
        m = _dnp3(connection)
        objs = parse_data(objects, "hex") if objects else b""
        if function in (3, 4, 5, 6, 13, 14, 15, 16, 17, 18, 31):
            m.conn.note(f"DNP3 raw request function {function}")
        frags = m.request(function, objs, timeout, expect_response=function not in (6,))
        return _dnp3_result(m, frags, {"responses": [{k: v for k, v in f.items() if not k.startswith("_")} for f in frags]}, True)

    @tool
    def dnp3_decode(data: str, format: str = "hex") -> dict:
        """Decode captured DNP3 bytes offline: link frames (CRC checked), transport reassembly, application
        function, IIN and objects/points. Paste one frame or a whole stream."""
        return dnp3.decode_stream(parse_data(data, format))

    # ================================================================== IEC 60870-5-104

    def _iec104(cid: str) -> iec104.Iec104Client:
        c, s = _slot(cid)
        if c.transport.kind != "tcp":
            raise ToolFailure("IEC 104 runs over TCP: open_tcp(host, 2404)")
        cl = s.get("iec104")
        if cl is None:
            cl = s["iec104"] = iec104.Iec104Client(c)
        return cl

    def _iec104_out(cl: iec104.Iec104Client, extra: dict) -> dict:
        out = {"vs": cl.vs, "vr": cl.vr, **extra}
        if cl.problems:
            out["problems"] = cl.problems[-10:]
            cl.problems.clear()
        if cl.events:
            out["spontaneous_waiting"] = len(cl.events)
        return out

    @tool
    def iec104_start(connection: str, common_address: int = 1, originator: int = 0, k: int = 12, w: int = 8, timeout: float = 5.0) -> dict:
        """Start IEC 60870-5-104 data transfer on a TCP connection to port 2404 (STARTDT act/con).
        common_address: the station address (ASDU common address, often 1). k/w: flow control windows (12/8 default).
        Many RTUs accept only one client at a time and only from configured IPs. After this the server may
        send spontaneous data; collect it with iec104_listen."""
        c, s = _slot(connection)
        if c.transport.kind != "tcp":
            raise ToolFailure("IEC 104 runs over TCP: open_tcp(host, 2404)")
        old = s.get("iec104")
        if old is not None and old.started and old.conn is c and old.common_address == common_address:
            return _iec104_out(old, {"started": True, "already_started": True, "common_address": common_address})
        cl = s["iec104"] = iec104.Iec104Client(c, common_address, originator, k, w, timeout)
        cl.start()
        return _iec104_out(cl, {"started": True, "common_address": common_address})

    @tool
    def iec104_stop(connection: str) -> dict:
        """Stop IEC 104 data transfer (STOPDT act/con). The TCP connection stays open."""
        cl = _iec104(connection)
        return _iec104_out(cl, {"stopped": cl.stop()})

    @tool
    def iec104_test(connection: str) -> dict:
        """Send TESTFR act and wait for TESTFR con: checks the 104 link is alive."""
        cl = _iec104(connection)
        return _iec104_out(cl, {"testfr_con": cl.u_command("TESTFR act")})

    @tool
    def iec104_interrogation(connection: str, common_address: int | None = None, qoi: int = 20, timeout: float = 10.0) -> dict:
        """General interrogation (C_IC_NA_1, type 100): the station sends every point. qoi 20 = whole station,
        21..36 = group 1..16. Returns rows of ioa, type (M_SP_NA_1, M_ME_NC_1 ...), value, quality (IV invalid,
        NT not topical, SB, BL, OV) and time. Read-only. Starts data transfer if needed."""
        cl = _iec104(connection)
        r = cl.interrogation(qoi, common_address, timeout)
        return _iec104_out(cl, {"confirmed": r["confirmed"], "terminated": r["terminated"], "points": iec104.flatten_points(r["asdus"]), "asdus": len(r["asdus"])})

    @tool
    def iec104_counter_interrogation(connection: str, common_address: int | None = None, qcc: int = 5, timeout: float = 10.0) -> dict:
        """Counter interrogation (C_CI_NA_1, type 101): read integrated totals (energy counters). qcc 5 = general
        request without freeze (bits 6-7: 1 freeze without reset, 2 freeze with reset: those change counters)."""
        cl = _iec104(connection)
        r = cl.interrogation(qcc, common_address, timeout, counter=True)
        return _iec104_out(cl, {"confirmed": r["confirmed"], "terminated": r["terminated"], "points": iec104.flatten_points(r["asdus"])})

    @tool
    def iec104_clock_sync(connection: str, common_address: int | None = None, timeout: float = 5.0) -> dict:
        """Clock synchronization (C_CS_NA_1, type 103) with this computer's local time. Changes the station clock."""
        cl = _iec104(connection)
        return _iec104_out(cl, cl.clock_sync(common_address, timeout))

    @tool
    def iec104_command(
        connection: str,
        ioa: int,
        value: Any,
        kind: str = "single",
        mode: str = "select_execute",
        qualifier: int = 0,
        common_address: int | None = None,
        timeout: float = 5.0,
    ) -> dict:
        """OPERATES REAL EQUIPMENT (breakers, switches, setpoints). Confirm with the user first.
        kind: single (C_SC_NA_1, value true/false), double (C_DC_NA_1, value "on"/"off" or true/false),
        setpoint_float (C_SE_NC_1), setpoint_scaled (C_SE_NB_1), setpoint_normalized (C_SE_NA_1, -1..1).
        mode: select_execute (select, confirm, execute: the normal way) or direct. qualifier: QU 0 = default,
        1 short pulse, 2 long pulse, 3 persistent. Returns each confirmation; raises on negative confirmation."""
        cl = _iec104(connection)
        cl.conn.note(f"IEC 104 command {kind} IOA {ioa} = {value} ({mode})")
        return _iec104_out(cl, cl.command(ioa, kind, value, mode, qualifier, common_address, timeout))

    @tool
    def iec104_listen(connection: str, seconds: float = 5.0) -> dict:
        """Collect spontaneous/periodic data for `seconds` (plus anything received since the last call),
        acknowledging frames. Starts data transfer if needed."""
        cl = _iec104(connection)
        asdus = cl.listen(seconds)
        return _iec104_out(cl, {"asdus": len(asdus), "points": iec104.flatten_points(asdus)})

    @tool
    def iec104_decode(data: str, format: str = "hex", cot_size: int = 2, ca_size: int = 2, ioa_size: int = 3) -> dict:
        """Decode captured IEC 104 APDUs offline (APCI I/S/U, ASDU type, cause, common address, objects).
        Sizes can be changed for non-standard profiles."""
        return iec104.decode_stream(parse_data(data, format), cot_size=cot_size, ca_size=ca_size, ioa_size=ioa_size)

    # ================================================================== IEC 60870-5-101 / 103

    def _iec101(cid: str) -> iec101.Iec101Master:
        c, s = _slot(cid)
        if c.transport.kind not in ("serial", "sim", "tcp"):
            raise ToolFailure("IEC 101/103 run over serial (or a TCP serial server): use open_serial")
        m = s.get("iec101")
        if m is None:
            m = s["iec101"] = iec101.Iec101Master(c)
        return m

    def _iec101_out(m: iec101.Iec101Master, extra: dict, show_frames: bool = False) -> dict:
        out = {"link_address": m.link_address, "profile": m.profile, **extra}
        if show_frames:
            out["frames"] = m.trace[-20:]
        m.trace = m.trace[-50:]
        return out

    @tool
    def iec101_configure(
        connection: str,
        link_address: int = 1,
        link_address_size: int = 1,
        common_address: int | None = None,
        common_address_size: int = 1,
        cot_size: int = 1,
        ioa_size: int = 2,
        profile: str = "101",
        timeout: float = 1.0,
    ) -> dict:
        """Set IEC 60870-5-101 (or 103) parameters for a serial connection (open_serial, usually 8E1 at
        1200-19200 baud). These sizes are fixed per system and must match the outstation exactly:
        link_address_size 1 or 2 (0 for point-to-point), common_address_size 1 or 2, cot_size 1 or 2,
        ioa_size 1, 2 or 3. common_address defaults to link_address. profile: 101, or 103 for protection
        relays (103 uses link address size 1 and its own ASDUs)."""
        c, s = _slot(connection)
        if profile not in ("101", "103"):
            raise ToolFailure("profile must be 101 or 103")
        s["iec101"] = iec101.Iec101Master(c, link_address, link_address_size, cot_size, common_address_size, ioa_size, common_address, timeout, profile)
        return {"configured": True, **{k: v for k, v in locals().items() if k in ("link_address", "link_address_size", "common_address", "common_address_size", "cot_size", "ioa_size", "profile")}}

    @tool
    def iec101_link_init(connection: str, show_frames: bool = True) -> dict:
        """Start the FT1.2 link as unbalanced master: request status of link, reset of remote link
        (103: reset of communication unit), then poll class 1 while the outstation has data (end of
        initialization, identification). First thing to run on a 101/103 line."""
        m = _iec101(connection)
        return _iec101_out(m, m.init_link(), show_frames)

    @tool
    def iec101_poll(connection: str, klass: int = 2, count: int = 1, show_frames: bool = False) -> dict:
        """Poll for class 1 (events/urgent) or class 2 (cyclic) data `count` times and return the ASDUs.
        acd=true in a reply means class 1 data is waiting."""
        m = _iec101(connection)
        replies = [m.poll(klass if not m.acd else 1) for _ in range(max(1, min(count, 100)))]
        return _iec101_out(m, {"replies": replies, "acd": m.acd}, show_frames)

    @tool
    def iec101_interrogation(connection: str, qoi: int = 20, timeout: float = 10.0, show_frames: bool = False) -> dict:
        """General interrogation over IEC 101 (or 103 if configured): sends C_IC_NA_1 with SEND/CONFIRM and
        polls until activation termination. Returns rows of ioa, type, value, quality. Read-only.
        Run iec101_link_init first."""
        m = _iec101(connection)
        r = m.interrogation(qoi, timeout)
        if m.profile == "103":
            return _iec101_out(m, {"terminated": r["terminated"], "asdus": r["asdus"]}, show_frames)
        return _iec101_out(m, {"confirmed": r["confirmed"], "terminated": r["terminated"], "points": iec104.flatten_points(r["asdus"])}, show_frames)

    @tool
    def iec101_clock_sync(connection: str, timeout: float = 5.0) -> dict:
        """Clock synchronization (C_CS_NA_1) over IEC 101 with this computer's local time. Changes the station clock."""
        m = _iec101(connection)
        return _iec101_out(m, m.clock_sync(timeout))

    @tool
    def iec101_command(connection: str, ioa: int, value: Any, kind: str = "single", mode: str = "select_execute", qualifier: int = 0, timeout: float = 5.0) -> dict:
        """OPERATES REAL EQUIPMENT over IEC 101. Confirm with the user first. Same kinds and modes as iec104_command."""
        m = _iec101(connection)
        m.conn.note(f"IEC 101 command {kind} IOA {ioa} = {value} ({mode})")
        return _iec101_out(m, m.command(ioa, kind, value, mode, qualifier, timeout), True)

    @tool
    def iec103_interrogation(connection: str, scan_number: int = 1, timeout: float = 10.0, show_frames: bool = False) -> dict:
        """IEC 60870-5-103 general interrogation of a protection relay (type 7, FUN 255) and collection of the
        answers until GI termination (type 8): time-tagged messages (FUN/INF + on/off), measurands,
        identification. Configure with iec101_configure(profile="103") and run iec101_link_init first.
        FUN/INF meanings outside the compatible range are relay specific. Not tested on a real relay."""
        m = _iec101(connection)
        if m.profile != "103":
            raise ToolFailure('configure the connection with iec101_configure(..., profile="103") first')
        return _iec101_out(m, m.interrogation_103(scan_number, timeout), show_frames)

    @tool
    def iec101_decode(data: str, format: str = "hex", link_address_size: int = 1, cot_size: int = 1, common_address_size: int = 1, ioa_size: int = 2, profile: str = "101") -> dict:
        """Decode captured FT1.2 frames offline (E5, fixed 10..16, variable 68 L L 68..16) with control field,
        checksum check and ASDU (101 sizes or 103 ASDUs)."""
        return iec101.decode_stream(parse_data(data, format), link_address_size, cot_size, common_address_size, ioa_size, profile)

    # ================================================================== BACnet/IP

    def _bacnet(cid: str, timeout: float | None = None) -> bacnet.BacnetClient:
        c, s = _slot(cid)
        _need_udp(c, "BACnet/IP", 47808)
        cl = s.get("bacnet")
        if cl is None:
            cl = s["bacnet"] = bacnet.BacnetClient(c)
        if timeout is not None:
            cl.timeout = timeout
        return cl

    def _dadr(dadr: str | int | None) -> bytes:
        if dadr is None or dadr == "":
            return b""
        if isinstance(dadr, int):
            return bytes([dadr]) if dadr < 256 else dadr.to_bytes(2, "big")
        return parse_data(dadr, "hex")

    @tool
    def bacnet_who_is(target: str = "255.255.255.255", port: int = 47808, low: int | None = None, high: int | None = None, timeout: float = 3.0, local_port: int = 47808, bind_ip: str = "") -> dict:
        """Discover BACnet/IP devices: send Who-Is (optionally limited to device instances low..high) and list
        I-Am replies: device instance, IP:port, vendor id, max APDU, segmentation, and the network/MAC of devices
        behind a BACnet router (MS/TP). target: broadcast address of the subnet (e.g. 192.168.1.255) or a
        device IP for unicast. Binds UDP 47808 to hear broadcast I-Ams (falls back to a random port if busy).
        On Windows allow Python through the firewall for UDP, or replies are dropped."""
        return bacnet.discover(target, port, low, high, timeout, local_port, bind_ip)

    @tool
    def bacnet_read_property(
        connection: str,
        object_type: str,
        instance: int,
        property: str = "present-value",
        array_index: int | None = None,
        dnet: int | None = None,
        dadr: str | None = None,
        timeout: float = 3.0,
    ) -> dict:
        """ReadProperty from a BACnet/IP device (open_udp(ip, 47808) first). object_type: analog-input, AI, AO, AV,
        BI, BO, BV, MSI, MSO, MSV, device, ... or a number. property: present-value, object-name, description,
        units, status-flags, out-of-service, priority-array, object-list, vendor-name, model-name ... or a number.
        array_index: element of an array property (0 = array size). dnet/dadr: network number and MAC (hex, e.g.
        "05") of a device behind a router (from bacnet_who_is). Example: bacnet_read_property("udp1", "AI", 1)."""
        cl = _bacnet(connection, timeout)
        a = cl.read_property(bacnet.object_type_id(object_type), instance, bacnet.property_id(property), array_index, dnet, _dadr(dadr))
        return {k: v for k, v in a.items() if k not in ("type", "invoke_id", "service_id", "segmented", "more_follows")}

    @tool
    def bacnet_read_multiple(connection: str, objects: list[dict], dnet: int | None = None, dadr: str | None = None, timeout: float = 3.0) -> dict:
        """ReadPropertyMultiple: several properties of several objects in one request (not every device supports
        it; fall back to bacnet_read_property). objects: [{"object_type": "AI", "instance": 1,
        "properties": ["present-value", "units", "object-name"]}, ...]. Property "all" asks for every property."""
        cl = _bacnet(connection, timeout)
        specs = []
        for o in objects:
            props = [(bacnet.property_id(p), None) for p in o.get("properties", ["present-value"])]
            specs.append((bacnet.object_type_id(o["object_type"]), int(o["instance"]), props))
        return {"results": cl.read_multiple(specs, dnet, _dadr(dadr))}

    @tool
    def bacnet_write_property(
        connection: str,
        object_type: str,
        instance: int,
        value: Any,
        property: str = "present-value",
        priority: int | None = None,
        value_type: str | None = None,
        array_index: int | None = None,
        dnet: int | None = None,
        dadr: str | None = None,
        timeout: float = 3.0,
    ) -> dict:
        """CHANGES THE BUILDING (setpoints, fans, valves, dampers). Confirm with the user first.
        WriteProperty. For commandable objects (AO, BO, MSO, and AV/BV/MSV that have a priority-array) give
        priority 1-16 (8 = manual operator, 16 = lowest); writing value null at the same priority releases it.
        value_type: real, unsigned, signed, enumerated, boolean, null, character-string, double, ...; when omitted
        it is chosen from the object type (AO/AV present-value real, BO/BV enumerated 0/1, MSO/MSV unsigned)."""
        cl = _bacnet(connection, timeout)
        ot = bacnet.object_type_id(object_type)
        pid = bacnet.property_id(property)
        vt = value_type or bacnet.default_value_type(ot, pid, value)
        if vt == "enumerated" and isinstance(value, str):
            value = {"inactive": 0, "active": 1, "off": 0, "on": 1}.get(value.lower(), value)
        enc = bacnet.app_encode(value, vt)
        cl.conn.note(f"BACnet write {bacnet.object_name(ot)}:{instance} {bacnet.property_name(pid)} = {value!r} ({vt}) priority {priority}")
        cl.write_property(ot, instance, pid, enc, priority, array_index, dnet, _dadr(dadr))
        return {"written": True, "object": f"{bacnet.object_name(ot)}:{instance}", "property": bacnet.property_name(pid), "value": value, "value_type": vt, "priority": priority}

    @tool
    def bacnet_device_info(connection: str, device_instance: int, dnet: int | None = None, dadr: str | None = None, timeout: float = 3.0) -> dict:
        """Read the identity of a BACnet device object: object-name, vendor-name, vendor-identifier, model-name,
        firmware-revision, application-software-version, protocol-revision, system-status, location, description,
        max-apdu, segmentation, and the number of objects. Read-only."""
        cl = _bacnet(connection, timeout)
        da = _dadr(dadr)
        props = ["object-name", "vendor-name", "vendor-identifier", "model-name", "firmware-revision", "application-software-version", "protocol-version", "protocol-revision", "system-status", "location", "description", "max-apdu-length-accepted", "segmentation-supported"]
        out: dict[str, Any] = {"device_instance": device_instance}
        errors = {}
        for p in props:
            try:
                out[p] = cl.read_property(8, device_instance, bacnet.property_id(p), None, dnet, da)["value"]
            except bacnet.BacnetError as e:
                if "no reply" in str(e) and len(errors) == 0 and len(out) == 1:
                    raise
                errors[p] = str(e)
        try:
            out["object_count"] = cl.read_property(8, device_instance, 76, 0, dnet, da)["value"]
        except bacnet.BacnetError as e:
            errors["object-list[0]"] = str(e)
        if errors:
            out["unavailable"] = errors
        return out

    @tool
    def bacnet_object_list(connection: str, device_instance: int, with_names: bool = True, max_objects: int = 200, dnet: int | None = None, dadr: str | None = None, timeout: float = 3.0) -> dict:
        """List the objects of a BACnet device (object-list), optionally with object-name, present-value and
        units of each. Reads the whole list at once, or element by element when the device needs segmentation.
        max_objects limits the work on large controllers."""
        cl = _bacnet(connection, timeout)
        da = _dadr(dadr)
        method = "whole array"
        try:
            vals = cl.read_property(8, device_instance, 76, None, dnet, da)["values"]
        except bacnet.BacnetError as e:
            if not isinstance(e, bacnet.BacnetAbort) and "reject" not in str(e) and "segment" not in str(e):
                raise
            method = "element by element"
            n = cl.read_property(8, device_instance, 76, 0, dnet, da)["value"]
            vals = [cl.read_property(8, device_instance, 76, k, dnet, da)["value"] for k in range(1, min(int(n), max_objects) + 1)]
        objs = [v for v in vals if isinstance(v, dict) and "id" in v]
        total = len(objs)
        objs = objs[:max_objects]
        rows = []
        for o in objs:
            row: dict[str, Any] = {"object": o["id"]}
            if with_names and o["type_id"] != 8:
                for p, key in ((77, "name"), (85, "present_value"), (117, "units")):
                    if p == 117 and o["type_id"] not in (0, 1, 2, 23, 46):
                        continue
                    try:
                        row[key] = cl.read_property(o["type_id"], o["instance"], p, None, dnet, da)["value"]
                    except bacnet.BacnetError:
                        pass
            rows.append(row)
        return {"device_instance": device_instance, "method": method, "total": total, "objects": rows, **({"truncated_to": max_objects} if total > max_objects else {})}

    @tool
    def bacnet_decode(data: str, format: str = "hex", layer: str = "bvlc") -> dict:
        """Decode a captured BACnet packet offline. layer: bvlc (BACnet/IP datagram starting 81 ..) or npdu
        (NPDU+APDU, e.g. the data of an MS/TP frame)."""
        b = parse_data(data, format)
        return bacnet.parse_packet(b) if layer == "bvlc" else bacnet.parse_npdu_apdu(b)

    # ================================================================== BACnet MS/TP

    @tool
    def mstp_listen(connection: str, seconds: float = 5.0) -> dict:
        """Listen to a BACnet MS/TP RS-485 trunk (open_serial at the trunk baud, 8N1; usually 38400 or 76800,
        also 9600/19200/57600/115200) and report: masters passing the token (MAC addresses), who answers Poll For
        Master, slaves, data frames and BACnet services seen, device instances from I-Am, CRC errors, hints
        (Max_Master, baud). Listen only: nothing is transmitted."""
        c = conn(connection)
        if c.transport.kind not in ("serial", "sim", "tcp"):
            raise ToolFailure("MS/TP listening needs a serial connection to the RS-485 trunk")
        return mstp.listen(c, seconds)

    @tool
    def mstp_decode(data: str, format: str = "hex") -> dict:
        """Decode captured MS/TP bytes offline: frames (55 FF ...), header/data CRC check, BACnet content of
        data frames, and a summary of the token ring."""
        b = parse_data(data, format)
        frames, stats = mstp.find_frames(b)
        return {"frames": [{"offset": o, **f} for o, f in frames[:200]], "summary": mstp.summarize([f for _, f in frames], stats)}

    # ================================================================== SNMP

    def _snmp(cid: str, community: str, version: str, timeout: float) -> snmp.SnmpClient:
        c, s = _slot(cid)
        _need_udp(c, "SNMP", 161)
        cl = s.get("snmp")
        if cl is None:
            cl = s["snmp"] = snmp.SnmpClient(c)
        cl.community, cl.version, cl.timeout = community, version, timeout
        return cl

    @tool
    def snmp_get(connection: str, oids: list[str], community: str = "public", version: str = "2c", timeout: float = 2.0) -> dict:
        """SNMP GET of one or more OIDs (open_udp(ip, 161) first). OIDs as numbers ("1.3.6.1.2.1.1.5.0") or names
        with instance ("sysName.0", "sysDescr.0", "sysUpTime.0", "upsBatteryStatus.0"). version: 2c or 1.
        A wrong community gets no reply at all (looks like a timeout). Read-only."""
        return {"varbinds": _snmp(connection, community, version, timeout).get(oids)}

    @tool
    def snmp_get_next(connection: str, oids: list[str], community: str = "public", version: str = "2c", timeout: float = 2.0) -> dict:
        """SNMP GETNEXT: the next OID after each given one (to explore a MIB step by step). Read-only."""
        return {"varbinds": _snmp(connection, community, version, timeout).get_next(oids)}

    @tool
    def snmp_get_bulk(connection: str, oids: list[str], non_repeaters: int = 0, max_repetitions: int = 10, community: str = "public", timeout: float = 2.0) -> dict:
        """SNMP v2c GETBULK: up to max_repetitions successors of each OID in one request. Read-only."""
        return {"varbinds": _snmp(connection, community, "2c", timeout).get_bulk(oids, non_repeaters, max_repetitions)}

    @tool
    def snmp_walk(connection: str, oid: str = "1.3.6.1.2.1.1", max_rows: int = 500, community: str = "public", version: str = "2c", timeout: float = 2.0) -> dict:
        """Walk an SNMP subtree (GETBULK on v2c, GETNEXT on v1). Examples: "system" (1.3.6.1.2.1.1), "ifTable"
        (1.3.6.1.2.1.2.2, interfaces with status and error counters), "upsMIB" (1.3.6.1.2.1.33, standard UPS MIB),
        "1.3.6.1.4.1.318" (APC). max_rows caps the result. Read-only."""
        cl = _snmp(connection, community, version, timeout)
        rows, complete = cl.walk(oid, max_rows)
        out: dict[str, Any] = {"root": oid, "rows": rows, "count": len(rows), "complete": complete}
        if snmp.oid_in_subtree(".".join(map(str, snmp.parse_oid(oid))), "1.3.6.1.2.1.2.2") or ".".join(map(str, snmp.parse_oid(oid))) == "1.3.6.1.2.1.2":
            out["interfaces"] = snmp.summarize_if_table(rows)
        return out

    @tool
    def snmp_set(connection: str, oid: str, value: Any, type: str = "i", community: str = "private", version: str = "2c", timeout: float = 2.0) -> dict:
        """CHANGES DEVICE CONFIGURATION (port shutdown, UPS outlet/shutdown commands, names). Confirm with the
        user first. SNMP SET of one OID. type: i INTEGER, u Gauge32, c Counter32, t TimeTicks, s string, x hex
        string, o OID, a IpAddress. community: the write community (often different from the read one).
        Example: snmp_set("udp1", "sysLocation.0", "Pump house", "s")."""
        cl = _snmp(connection, community, version, timeout)
        cl.conn.note(f"SNMP SET {oid} = {value!r} ({type})")
        return {"varbinds": cl.set(oid, value, type, community)}

    @tool
    def snmp_identify(connection: str, community: str = "public", version: str = "2c", timeout: float = 2.0) -> dict:
        """Identify an SNMP device: system group (description, object id with vendor, uptime, name, location,
        contact), interface count, and the standard UPS-MIB status if present (battery status, charge, minutes
        remaining, output source, load). Good first call for managed switches, UPSs, PDUs and gateways."""
        cl = _snmp(connection, community, version, timeout)
        sys_oids = ["sysDescr.0", "sysObjectID.0", "sysUpTime.0", "sysName.0", "sysLocation.0", "sysContact.0"]
        out: dict[str, Any] = {}
        for vb in cl.get(sys_oids):
            key = vb["name"].split(".")[0]
            out[key] = vb.get("value_name", vb["value"]) if key == "sysObjectID" else vb.get("uptime", vb["value"]) if key == "sysUpTime" else vb["value"]
        try:
            out["ifNumber"] = cl.get(["ifNumber.0"])[0]["value"]
        except snmp.SnmpError:
            pass
        ups_oids = ["upsIdentManufacturer.0", "upsIdentModel.0", "upsBatteryStatus.0", "upsEstimatedChargeRemaining.0", "upsEstimatedMinutesRemaining.0", "upsOutputSource.0", "upsOutputPercentLoad.1", "upsInputVoltage.1", "upsOutputVoltage.1"]
        try:
            ups = {}
            for vb in cl.get(ups_oids):
                if vb["type"] in ("noSuchObject", "noSuchInstance"):
                    continue
                ups[vb["name"]] = vb.get("meaning", vb.get("scaled", vb["value"]))
            if ups:
                out["ups"] = ups
        except snmp.SnmpError:
            pass
        return out

    # ================================================================== KNXnet/IP

    @tool
    def knx_search(target: str = knx.MULTICAST, port: int = knx.PORT, timeout: float = 3.0, local_ip: str | None = None, bind_ip: str = "") -> dict:
        """Find KNX IP interfaces and routers: KNXnet/IP SEARCH_REQUEST to multicast 224.0.23.12:3671 (or a given
        IP). Lists name, KNX individual address, medium (TP1, KNX IP), serial, MAC, supported services
        (tunnelling, routing). local_ip: this PC's address on the KNX network if it has several. Optional
        feature: discovery only, no group telegrams."""
        return {"devices": knx.search(target, port, timeout, local_ip, bind_ip)}

    @tool
    def knx_describe(host: str, port: int = knx.PORT, timeout: float = 2.0, local_ip: str | None = None, bind_ip: str = "") -> dict:
        """KNXnet/IP DESCRIPTION_REQUEST to one KNX IP interface/router: device information and service families."""
        return knx.describe(host, port, timeout, local_ip, bind_ip)

    _ = ProtocolError  # re-exported errors are turned into ToolFailure by tools._guard
