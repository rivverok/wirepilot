"""The toolbox: every operation the MCP server and the web UI expose, as plain functions.

Each function takes JSON-friendly arguments and returns a JSON-friendly dict, so the same
code serves MCP clients (AI), the web UI (/api/tool/<name>) and tests.
"""

from __future__ import annotations

import functools
import re
import time
from pathlib import Path
from typing import Any, Callable

from . import analysis, catalog, checksums, diagnostics
from .connection import ConnectionManager, event_to_json
from .library import get_library
from .protocols import ProtocolError, canopen, modbus, scpi, uss
from .transports import TransportError
from .util import parse_data, render

CAPTURE_DIR = Path.cwd() / "captures"


class Toolbox(dict):
    """name -> tool function, plus `groups`: toolset name -> its tool names ("core" for the built-ins)."""

    groups: dict[str, list[str]]


class ToolFailure(RuntimeError):
    """An anticipated failure whose message is meant for the caller."""


EXPECTED = (KeyError, ValueError, TransportError, ProtocolError, ToolFailure, OSError, TimeoutError)


def _guard(fn: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except ToolFailure:
            raise
        except EXPECTED as e:
            msg = e.args[0] if isinstance(e, KeyError) and e.args else str(e)
            raise ToolFailure(f"{type(e).__name__}: {msg}") from e

    return wrapper


def build_toolbox(manager: ConnectionManager, toolsets: list[str] | None = None) -> Toolbox:
    """All core tools plus the protocol toolsets (all of them, or only those named)."""
    tools = Toolbox()

    def tool(fn: Callable[..., Any]) -> Callable[..., Any]:
        if fn.__name__ in tools:
            raise ValueError(f"duplicate tool name {fn.__name__!r} ({fn.__module__})")
        if not (fn.__doc__ or "").strip():
            raise ValueError(f"tool {fn.__name__!r} has no docstring")
        tools[fn.__name__] = _guard(fn)
        return fn

    def conn(cid: str):
        return manager.get(cid)

    # ================================================================== discovery & library

    @tool
    def list_ports() -> dict:
        """List serial ports (with the USB adapter identified from its USB id), and on Linux/Raspberry Pi
        also SocketCAN interfaces, I2C buses and SPI devices. Start here."""
        return diagnostics.list_ports()

    @tool
    def list_connections() -> dict:
        """Open connections with their settings, traffic counters, echo state and last error."""
        return {"connections": manager.list()}

    @tool
    def library_search(query: str = "", kind: str | None = None) -> dict:
        """Search the device / adapter / protocol library. kind: device, adapter, protocol or omit for all.
        Example queries: "powerflex", "siemens v20", "rs485", "can adapter", "modbus"."""
        k = f"{kind}s" if kind and not kind.endswith("s") else kind
        return {"results": get_library().search(query, k)}

    @tool
    def library_get(entry_id: str) -> dict:
        """Full library entry: interfaces, pinouts, default line settings, device-side settings,
        register maps, first steps, troubleshooting."""
        kind, e = get_library().get(entry_id)
        return {"kind": kind, "entry": {k: v for k, v in e.items() if not k.startswith("_")}}

    @tool
    def hookup_guide(device: str, host: str = "pc", interface: str | None = None) -> dict:
        """How to connect to a device: which port on the device, suggested USB adapter (or Pi HAT),
        wiring and termination, line settings, the device parameters to set, and first commands to run.
        host: "pc" (Windows/Linux PC) or "pi" (Raspberry Pi). interface: filter, e.g. "rs485", "ethernet"."""
        return get_library().hookup(device, host, interface)

    # ================================================================== connections

    def _opened(c) -> dict:
        return {"connection": c.id, **c.summary()}

    @tool
    def open_serial(
        port: str,
        baudrate: int = 9600,
        framing: str = "8N1",
        rtscts: bool = False,
        xonxoff: bool = False,
        rs485_rts_control: bool = False,
        name: str = "",
    ) -> dict:
        """Open a serial port (RS-232/485/422/TTL through any USB adapter, or the Pi UART).
        port: COM3, /dev/ttyUSB0, /dev/serial0, or a pyserial URL (loop://, socket://host:port, rfc2217://host:port).
        framing: data bits, parity (N/E/O/M/S), stop bits, e.g. 8N1, 8E1, 7E1.
        rs485_rts_control: Linux kernel RS-485 mode (RTS drives the transceiver enable) for adapters without auto direction.
        Returns a connection id used by every other tool."""
        existing = manager.find_by_port(port)
        if existing:
            raise ToolFailure(f"{port} is already open as {existing.id}; use that id or close it first")
        c = manager.open("serial", name=name, port=port, baudrate=baudrate, framing=framing, rtscts=rtscts, xonxoff=xonxoff, rs485_rts_control=rs485_rts_control)
        return _opened(c)

    @tool
    def open_tcp(host: str, port: int, name: str = "") -> dict:
        """Open a TCP connection (Modbus TCP on 502, SCPI on 5025, serial device servers, raw sockets)."""
        return _opened(manager.open("tcp", name=name, host=host, port=port))

    @tool
    def open_udp(host: str, port: int, local_port: int = 0, local_host: str = "", name: str = "") -> dict:
        """Open a UDP socket that sends to host:port and receives on local_port (0 = any free port).
        local_host picks the local interface address to bind ("" = all interfaces). Used for FINS/UDP, BACnet/IP,
        SNMP, KNXnet/IP and raw UDP devices."""
        return _opened(manager.open("udp", name=name, host=host, port=port, local_port=local_port, local_host=local_host))

    @tool
    def open_can(interface: str, channel: str, bitrate: int = 500000, fd: bool = False, name: str = "") -> dict:
        """Open a CAN bus. interface/channel examples: socketcan/can0 (Pi HAT or any adapter on Linux),
        pcan/PCAN_USBBUS1 (PEAK on Windows), gs_usb/0 (candleLight on Windows), slcan/COM5@115200,
        kvaser/0, virtual/test (software bus for practice)."""
        return _opened(manager.open("can", name=name, interface=interface, channel=channel, bitrate=bitrate, fd=fd))

    @tool
    def open_sim(device: str = "modbus", baudrate: int = 9600, framing: str = "8N1", name: str = "") -> dict:
        """Open a simulated endpoint to practise without hardware. device: echo (TX-RX jumper),
        modbus (Modbus RTU unit 1 that only answers at 19200 8E1, so line scans can be tried),
        scpi (instrument answering *IDN?, MEAS:VOLT?, SYST:ERR?)."""
        from .transports.serial_port import parse_framing

        f = parse_framing(framing)
        return _opened(manager.open("sim", name=name, device=device, baudrate=baudrate, parity=f["parity"], bytesize=f["bytesize"], stopbits=f["stopbits"]))

    @tool
    def close_connection(connection: str) -> dict:
        """Close a connection and release the port."""
        manager.close(connection)
        return {"closed": connection}

    @tool
    def configure_serial(connection: str, baudrate: int | None = None, framing: str | None = None, rtscts: bool | None = None, xonxoff: bool | None = None) -> dict:
        """Change line settings of an open serial connection without closing it."""
        c = conn(connection)
        settings = c.transport.configure(baudrate=baudrate, framing=framing, rtscts=rtscts, xonxoff=xonxoff)
        c.echo = None
        c.note(f"line settings changed: {settings}")
        return settings

    @tool
    def control_lines(connection: str, rts: bool | None = None, dtr: bool | None = None, send_break_s: float | None = None) -> dict:
        """Set RTS/DTR, send a break, and read CTS/DSR/RI/CD. Useful for devices powered or reset by
        handshake lines and for checking RS-232 handshake wiring."""
        return conn(connection).transport.control(rts=rts, dtr=dtr, send_break=send_break_s)

    # ================================================================== raw I/O

    @tool
    def send(connection: str, data: str, format: str = "ascii", can_id: int | None = None, extended: bool | None = None) -> dict:
        """Write bytes. format: ascii (with escapes \\r \\n \\xHH), hex ("01 03 00 00"), base64.
        For CAN connections give can_id (and extended for 29-bit ids)."""
        c = conn(connection)
        payload = parse_data(data, format)
        meta: dict[str, Any] = {}
        if c.transport.kind == "can":
            if can_id is None:
                raise ToolFailure("CAN send needs can_id")
            meta["can_id"] = can_id
            if extended is not None:
                meta["extended"] = extended
        c.write(payload, **meta)
        return {"sent": render(payload)}

    @tool
    def read(connection: str, timeout: float = 1.0, max_bytes: int | None = None, until: str | None = None, until_format: str = "ascii", idle: float | None = 0.1, format: str = "both") -> dict:
        """Read received bytes not yet consumed. Returns when `until` is seen (e.g. "\\r\\n"),
        max_bytes arrive, the line is quiet for `idle` seconds after data, or timeout.
        format: both, hex, ascii, base64."""
        c = conn(connection)
        if c.transport.framed:
            frames = c.read_frames(timeout=timeout)
            return {"frames": [{**render(f.data, format), **({"meta": f.meta} if f.meta else {})} for f in frames]}
        stop = parse_data(until, until_format) if until else None
        data = c.read(max_bytes=max_bytes, timeout=timeout, until=stop, idle=idle)
        out = render(data, format)
        if not data:
            out["note"] = "nothing received"
        return out

    @tool
    def transact(
        connection: str,
        data: str,
        format: str = "ascii",
        timeout: float = 1.0,
        until: str | None = None,
        until_format: str = "ascii",
        idle: float = 0.05,
        strip_echo: bool = True,
        reply_format: str = "both",
    ) -> dict:
        """Send and wait for the reply in one step (clears unread input first). The reply ends at
        `until` (e.g. "\\r" or "\\n"), or when the line goes quiet for `idle` seconds, or at timeout.
        strip_echo removes our own transmission if a 2-wire RS-485 adapter echoes it."""
        c = conn(connection)
        payload = parse_data(data, format)
        stop = parse_data(until, until_format) if until else None
        r = c.transact(payload, timeout=timeout, until=stop, idle=idle, strip_echo=strip_echo)
        return {"sent": render(payload), "reply": render(r["rx"], reply_format), "elapsed_ms": r["elapsed_ms"], "first_byte_ms": r["first_byte_ms"], "echo_stripped": r["echo_stripped"]}

    @tool
    def traffic_log(connection: str, since_seq: int = 0, limit: int = 100, format: str = "both") -> dict:
        """Timestamped traffic log (tx, rx, info, error events). Pass the last seq you saw as since_seq
        to get only newer events; with since_seq=0 the last `limit` events are returned."""
        evs = conn(connection).events_since(since_seq, limit)
        return {"events": [event_to_json(e, format) for e in evs], "last_seq": evs[-1]["seq"] if evs else since_seq}

    @tool
    def note(connection: str, text: str) -> dict:
        """Put a marker in the traffic log (e.g. "swapped A/B now"), to keep captures readable."""
        conn(connection).note(text)
        return {"ok": True}

    @tool
    def save_capture(connection: str, filename: str) -> dict:
        """Save the traffic log as JSON Lines in the server's captures/ folder (filename only, no path)."""
        if not re.fullmatch(r"[\w.\-]+", filename) or ".." in filename:
            raise ToolFailure("filename may contain letters, digits, '.', '-', '_' only")
        p = conn(connection).save_capture(CAPTURE_DIR / (filename if filename.endswith(".jsonl") else filename + ".jsonl"))
        return {"saved": str(p)}

    # ================================================================== CAN

    @tool
    def can_send(connection: str, can_id: int, data: str = "", extended: bool | None = None, rtr: bool = False) -> dict:
        """Send one CAN frame. data in hex ("01 02"), up to 8 bytes (64 for CAN FD)."""
        payload = parse_data(data, "hex") if data else b""
        meta: dict[str, Any] = {"can_id": can_id, "rtr": rtr}
        if extended is not None:
            meta["extended"] = extended
        conn(connection).write(payload, **meta)
        return {"sent": {"can_id": f"0x{can_id:X}", **render(payload, "hex")}}

    @tool
    def can_read(connection: str, timeout: float = 1.0, max_frames: int = 100, can_id: int | None = None, decode: str = "canopen") -> dict:
        """Receive CAN frames (optionally only one id). decode: canopen, j1939 or none."""
        frames = conn(connection).read_frames(max_frames=max_frames, timeout=timeout, can_id=can_id)
        out = []
        for f in frames:
            item = {"id": f"0x{f.meta.get('can_id', 0):X}", "ext": f.meta.get("extended"), "data": f.data.hex(" ")}
            if decode == "canopen" and not f.meta.get("extended"):
                item["canopen"] = canopen.decode_frame(f.meta.get("can_id", 0), f.data)
            elif decode == "j1939" and f.meta.get("extended"):
                item["j1939"] = _j1939(f.meta.get("can_id", 0))
            out.append(item)
        return {"frames": out, "count": len(out)}

    @tool
    def analyze_can(connection: str, seconds: float | None = 10.0, listen_s: float = 0.0) -> dict:
        """Summarise CAN traffic: ids, counts, rates, changing bytes, and CANopen/J1939/OBD-II naming.
        Frames are logged in the background while the connection is open. listen_s: seconds to wait
        first (use 5-10 on a fresh connection). seconds: how far back to look. Use it to understand an unknown bus."""
        c = conn(connection)
        if listen_s:
            time.sleep(min(float(listen_s), 60.0))
            if seconds is not None:
                seconds = max(seconds, float(listen_s) + 0.5)
        cutoff = time.time() - seconds if seconds else 0
        evs = [e for e in c.events_since(0, 1_000_000) if e["dir"] == "rx" and e["t"] >= cutoff]
        if not evs:
            return {
                "frames": 0,
                "hint": "No CAN frames received. Most often the bitrate is wrong (cars 500000, trucks/engines/boats 250000, "
                "CANopen/DeviceNet 125000-1000000), CAN_H/CAN_L are swapped or not connected, the bus is not powered "
                "(ignition off), or the bus has no termination (power off and measure about 60 ohm between H and L). "
                "Some buses are silent until a tester asks: try obd_detect or j1939_address_claims.",
            }
        span = max(evs[-1]["t"] - evs[0]["t"], 1e-6)
        by_id: dict[int, list[dict]] = {}
        for e in evs:
            by_id.setdefault(e["meta"].get("can_id", -1), []).append(e)
        ids = []
        for cid, lst in sorted(by_id.items()):
            datas = [e["data"] for e in lst]
            changing = sorted({i for d in datas for i in range(len(d)) if any(len(o) > i and o[i] != d[i] for o in datas)})
            ext = lst[0]["meta"].get("extended")
            item: dict[str, Any] = {"id": f"0x{cid:X}", "ext": ext, "count": len(lst), "rate_hz": round(len(lst) / span, 2), "last": datas[-1].hex(" "), "changing_bytes": changing}
            if ext:
                item["j1939"] = _j1939(cid)
            else:
                item["canopen"] = canopen.decode_frame(cid, datas[-1])
            described = _describe_can(cid, bool(ext), datas[-1])
            if described:
                item["meaning"] = described
            ids.append(item)
        errors = sum(1 for e in evs if e["meta"].get("error_frame"))
        return {"frames": len(evs), "seconds": round(span, 2), "ids": ids, "error_frames": errors}

    def _describe_can(can_id: int, extended: bool, data: bytes) -> dict | None:
        """Richer naming (OBD-II, UDS, J1939, NMEA 2000, DeviceNet) when protocols/recognize_can.py is present."""
        try:
            from .protocols.recognize_can import describe_frame
        except ImportError:
            return None
        try:
            return describe_frame(can_id, extended, data)
        except Exception as e:  # never let naming break analysis
            return {"error": repr(e)}

    def _j1939(can_id: int) -> dict:
        prio = (can_id >> 26) & 0x7
        pf = (can_id >> 16) & 0xFF
        ps = (can_id >> 8) & 0xFF
        sa = can_id & 0xFF
        dp = (can_id >> 24) & 0x1
        pgn = (dp << 16) | (pf << 8) | (ps if pf >= 240 else 0)
        names = {61444: "EEC1 engine speed", 65262: "ET1 engine temperature", 65263: "engine fluid level/pressure", 65265: "CCVS vehicle speed", 65266: "fuel economy", 65270: "inlet/exhaust conditions", 65271: "vehicle electrical power", 59904: "request", 60928: "address claimed", 65226: "DM1 active diagnostic codes", 61443: "EEC2 accelerator pedal"}
        out = {"priority": prio, "pgn": pgn, "source_address": sa, "name": names.get(pgn, "")}
        if pf < 240:
            out["destination"] = ps
        return out

    # ================================================================== analysis

    @tool
    def analyze_traffic(connection: str, seconds: float | None = None) -> dict:
        """Analyse what has been received (and sent): recognised protocols (Modbus RTU/ASCII, NMEA, USS,
        ASCII text), frame timing, response times, echo, and likely line problems with suggestions."""
        c = conn(connection)
        evs = c.events_since(0, 1_000_000)
        if seconds:
            cutoff = time.time() - seconds
            evs = [e for e in evs if e["t"] >= cutoff]
        return analysis.analyze_events(evs, baudrate=c.transport.describe().get("baudrate"))

    @tool
    def analyze_data(data: str, format: str = "hex") -> dict:
        """Analyse a block of bytes you already have (pasted hex or text)."""
        return analysis.analyze_bytes(parse_data(data, format))

    @tool
    def checksum_compute(data: str, format: str = "hex", algorithm: str | None = None) -> dict:
        """Compute CRC/checksum of data: one algorithm or all (crc16_modbus, crc16_ccitt_false, crc16_xmodem,
        crc16_kermit, crc16_x25, crc16_arc, crc16_dnp, crc8 variants, crc32, sum8, xor8, lrc ...)."""
        return checksums.compute(parse_data(data, format), algorithm)

    @tool
    def checksum_identify(frame: str, format: str = "hex") -> dict:
        """Find which checksum a complete frame ends with (check value at the end, optionally followed by
        ETX/CR/LF, optionally covering the frame after an STX/address byte). For reverse-engineering vendor protocols."""
        m = checksums.identify(parse_data(frame, format))
        return {"matches": m[:10], "note": "8-bit checks match by chance 1 time in 256; trust a match only if it holds on several frames." if m else "no known checksum matches"}

    @tool
    def decode_registers(registers: list[int], dtype: str = "uint16", word_order: str = "big", scale: float = 1.0) -> dict:
        """Interpret raw 16-bit registers as uint16, int16, uint32, int32, float32, float64, ascii or hex.
        word_order big = high word first; little = low word first."""
        return {"values": modbus.decode_registers(registers, dtype, word_order, scale)}

    # ================================================================== diagnostics

    @tool
    def autobaud(connection: str, bauds: list[int] | None = None, framings: list[str] | None = None, probe: str | None = None, probe_format: str = "ascii", listen_s: float = 1.0) -> dict:
        """Find the baud rate/framing by trying settings and scoring what comes back. Without a probe it
        listens (for devices that talk on their own); with a probe (e.g. "\\r", "*IDN?\\n") it sends it at
        each setting. The best setting is applied to the connection. For Modbus use modbus_line_scan."""
        c = conn(connection)
        if c.transport.kind not in ("serial", "sim"):
            raise ToolFailure("autobaud works on serial connections")
        return diagnostics.autobaud(c, bauds, framings, parse_data(probe, probe_format) if probe else None, listen_s)

    @tool
    def loopback_test(connection: str, count: int = 5) -> dict:
        """Wiring/adapter self-test: with a TX-RX jumper (RS-232/TTL) or a 2-wire RS-485 adapter that
        echoes, sends patterns and checks they come back bit-exact."""
        return diagnostics.loopback_test(conn(connection), count=count)

    @tool
    def modbus_line_scan(connection: str, bauds: list[int] | None = None, framings: list[str] | None = None, units: list[int] | None = None, address: int = 0, fc: int = 3, timeout: float = 0.15, stop_on_first: bool = True) -> dict:
        """Find baud rate, framing and unit id of an unknown Modbus RTU device by polling every
        combination (defaults: 7 bauds x 8E1/8N1/8N2/8O1 x units 1,2,3,10,100,247). The first hit is applied."""
        c = conn(connection)
        r = diagnostics.modbus_line_scan(c, bauds, framings, units, address, fc, timeout, stop_on_first)
        return r

    @tool
    def modbus_scan_units(connection: str, first: int = 1, last: int = 247, mode: str = "rtu", address: int = 0, fc: int = 3, timeout: float = 0.2) -> dict:
        """List every Modbus unit id that answers on this line (at the current line settings)."""
        return diagnostics.modbus_scan_units(conn(connection), list(range(first, last + 1)), mode, address, fc, timeout)

    @tool
    def tcp_probe(host: str, ports: list[int] | None = None, identify: bool = True) -> dict:
        """Check which industrial services answer on a host (Modbus TCP 502, EtherNet/IP 44818, S7 102,
        OPC UA 4840, DNP3 20000, FINS 9600, SCPI 5025, serial servers 4001/10001, web, telnet, ssh...)
        and identify Modbus/EtherNet/IP devices."""
        return diagnostics.tcp_probe(host, ports, identify=identify)

    @tool
    def enip_discover(broadcast: str = "255.255.255.255", timeout: float = 2.0) -> dict:
        """Broadcast an EtherNet/IP ListIdentity and list every device that answers (Allen-Bradley PLCs,
        PowerFlex drives with Ethernet, Point I/O, Omron...): IP, vendor, product name, revision, serial."""
        return {"devices": diagnostics.enip_discover(broadcast, timeout)}

    # ================================================================== Modbus

    @tool
    def modbus_read(
        connection: str,
        unit: int,
        address: int,
        count: int = 1,
        fc: int = 3,
        mode: str = "rtu",
        dtype: str = "uint16",
        word_order: str = "big",
        scale: float = 1.0,
        timeout: float = 1.0,
    ) -> dict:
        """Read Modbus registers or bits. fc: 3 holding registers, 4 input registers, 1 coils, 2 discrete inputs.
        address is zero-based (manual's 40001 = 0, 30001 = 0). mode: rtu, ascii (serial) or tcp.
        dtype decodes the registers (uint16, int16, uint32, int32, float32, float64, ascii, hex)."""
        c = modbus.ModbusClient(conn(connection), mode=mode, unit=unit, timeout=timeout)
        r = c.call(modbus.pdu_read(fc, address, count))
        out: dict[str, Any] = {"unit": unit, "fc": fc, "address": address, **r, "frames": c.last}
        if "registers" in r and dtype != "uint16":
            out["decoded"] = modbus.decode_registers(r["registers"], dtype, word_order, scale)
        elif "registers" in r and scale != 1:
            out["decoded"] = modbus.decode_registers(r["registers"], "uint16", scale=scale)
        return out

    @tool
    def modbus_write(connection: str, unit: int, address: int, values: list[int], fc: int = 16, mode: str = "rtu", timeout: float = 1.0) -> dict:
        """Write Modbus registers or coils. fc 6 = one register (values[0]), 16 = several registers,
        5 = one coil (values[0] 0/1), 15 = several coils. Writes change the device: confirm with the user
        before writing to running machinery."""
        c = modbus.ModbusClient(conn(connection), mode=mode, unit=unit, timeout=timeout)
        if fc == 6:
            pdu = modbus.pdu_write_register(address, values[0])
        elif fc == 16:
            pdu = modbus.pdu_write_registers(address, values)
        elif fc == 5:
            pdu = modbus.pdu_write_coil(address, bool(values[0]))
        elif fc == 15:
            pdu = modbus.pdu_write_coils(address, [bool(v) for v in values])
        else:
            raise ToolFailure("fc must be 5, 6, 15 or 16")
        return {**c.call(pdu), "frames": c.last}

    @tool
    def modbus_request(connection: str, unit: int, pdu: str, mode: str = "rtu", timeout: float = 1.0) -> dict:
        """Send any Modbus PDU (function code + data, hex, without unit id or CRC) and return the reply PDU.
        Framing (CRC, LRC, MBAP header) is added for the chosen mode."""
        c = modbus.ModbusClient(conn(connection), mode=mode, unit=unit, timeout=timeout)
        req = parse_data(pdu, "hex")
        rsp = c.request(req)
        out: dict[str, Any] = {"reply_pdu": rsp.hex(" "), "frames": c.last}
        try:
            out["parsed"] = modbus.parse_response(req, rsp)
        except Exception as e:  # parsing is best-effort here
            out["parse_note"] = str(e)
        return out

    @tool
    def modbus_device_id(connection: str, unit: int, mode: str = "rtu", timeout: float = 1.0) -> dict:
        """Ask a Modbus device for its identity (FC43/14 vendor, product code, revision), falling back to FC17."""
        c = modbus.ModbusClient(conn(connection), mode=mode, unit=unit, timeout=timeout)
        try:
            return c.call(modbus.pdu_read_device_id())
        except modbus.ModbusError as e:
            try:
                return {"fc43": str(e), **c.call(modbus.pdu_report_server_id())}
            except modbus.ModbusError as e2:
                return {"fc43": str(e), "fc17": str(e2), "note": "device does not identify itself; use the library and register map"}

    # ================================================================== CANopen

    @tool
    def canopen_scan(connection: str, first: int = 1, last: int = 127, timeout: float = 0.05) -> dict:
        """Find CANopen nodes by SDO-reading object 0x1000 from each node id."""
        return {"nodes": canopen.scan(conn(connection), range(first, last + 1), timeout)}

    @tool
    def canopen_identify(connection: str, node: int) -> dict:
        """Read the standard identity objects of a CANopen node (device type, name, versions, 0x1018 identity)."""
        return canopen.identify(conn(connection), node)

    @tool
    def canopen_sdo_read(connection: str, node: int, index: int, subindex: int = 0, dtype: str = "hex") -> dict:
        """SDO upload of one object. index e.g. 0x1008 (pass as integer 4104). dtype: u8, u16, u32, i8, i16, i32 (signed), str, hex."""
        raw = canopen.sdo_upload(conn(connection), node, index, subindex)
        return {"node": node, "index": f"0x{index:04X}", "subindex": subindex, "raw": raw.hex(" "), "value": canopen.decode_value(raw, dtype)}

    @tool
    def canopen_sdo_write(connection: str, node: int, index: int, subindex: int, value: int, size: int = 4) -> dict:
        """SDO expedited download of an integer of `size` bytes (1, 2 or 4), little-endian."""
        canopen.sdo_download(conn(connection), node, index, subindex, value.to_bytes(size, "little", signed=value < 0))
        return {"ok": True}

    @tool
    def canopen_nmt(connection: str, command: str, node: int = 0) -> dict:
        """NMT command: start, stop, pre-operational, reset, reset-communication. node 0 = all nodes."""
        canopen.nmt(conn(connection), command, node)
        return {"sent": command, "node": node}

    # ================================================================== SCPI, USS

    @tool
    def scpi_query(connection: str, command: str, terminator: str = "\\n", timeout: float = 2.0) -> dict:
        """Send a SCPI command; commands ending in '?' wait for the reply. Example: *IDN?, MEAS:VOLT?, SYST:ERR?"""
        c = conn(connection)
        term = parse_data(terminator, "ascii")
        if command.strip().endswith("?"):
            return {"command": command, "reply": scpi.query(c, command, term, timeout)}
        scpi.write(c, command, term)
        return {"command": command, "sent": True}

    @tool
    def uss_transact(connection: str, address: int, read_parameter: int | None = None, index: int = 0, control_word: int = 0x047E, setpoint: int = 0, timeout: float = 0.5) -> dict:
        """Siemens USS request (PKW 4 words + PZD 2 words): optionally read a parameter (PNU), and send a
        control word and main setpoint. Use 8E1 at the drive's baud. Returns the parsed reply."""
        pkw = uss.pkw_read(read_parameter, index) if read_parameter is not None else (0, 0, 0, 0)
        frame = uss.build(address, pkw, (control_word, setpoint))
        r = conn(connection).transact(frame, timeout=timeout, complete=lambda b: (n := uss.expected_length(b)) is not None and len(b) >= n)
        out: dict[str, Any] = {"tx": frame.hex(" "), "rx": r["rx"].hex(" "), "elapsed_ms": r["elapsed_ms"]}
        if r["rx"]:
            try:
                out["parsed"] = uss.parse(r["rx"])
            except ValueError as e:
                out["parse_error"] = str(e)
        else:
            out["note"] = "no reply: check address (P2011), baud (P2010), 8E1, and that P2023 = 1 (USS)"
        return out

    # ================================================================== I2C / SPI (Raspberry Pi)

    @tool
    def i2c_scan(bus: int = 1) -> dict:
        """Scan an I2C bus (Raspberry Pi: bus 1 on pins 3/5) and name likely parts at each address."""
        from .transports.buses import I2CBus

        b = I2CBus(bus)
        try:
            return {"bus": bus, "devices": b.scan()}
        finally:
            b.close()

    @tool
    def i2c_read(address: int, length: int = 1, register: int | None = None, bus: int = 1) -> dict:
        """Read bytes from an I2C device, optionally after writing a register pointer."""
        from .transports.buses import I2CBus

        b = I2CBus(bus)
        try:
            return render(b.read(address, register, length), "hex")
        finally:
            b.close()

    @tool
    def i2c_write(address: int, data: str, register: int | None = None, bus: int = 1) -> dict:
        """Write hex bytes to an I2C device, optionally prefixed by a register number."""
        from .transports.buses import I2CBus

        b = I2CBus(bus)
        try:
            b.write(address, parse_data(data, "hex"), register)
            return {"ok": True}
        finally:
            b.close()

    @tool
    def spi_transfer(data: str, bus: int = 0, device: int = 0, speed_hz: int = 500000, mode: int = 0) -> dict:
        """Full-duplex SPI transfer (hex in, hex out) on /dev/spidev<bus>.<device>."""
        from .transports.buses import SPIBus

        b = SPIBus(bus, device, speed_hz, mode)
        try:
            return render(b.transfer(parse_data(data, "hex")), "hex")
        finally:
            b.close()

    # ================================================================== tool catalog
    # MCP clients see only catalog.ENTRY_TOOLS. These four tools are the table of contents
    # for the rest (see catalog.py).

    @tool
    def find_tools(query: str, limit: int = 8) -> dict:
        """Search all tools by what you want to do, e.g. "read engine fault codes", "find modbus baud rate",
        "read a logix tag". Returns names with one-line summaries; then describe_tools([names]) and run_tool."""
        hits = catalog.find(tools, query, max(1, min(limit, 20)))
        return {"tools": hits, "next": "describe_tools([names]) for parameters, then run_tool(name, arguments)." if hits else "No match. tool_index() lists every area."}

    @tool
    def tool_index(section: str | None = None) -> dict:
        """Table of contents of all tools. No argument: areas with their families. With an area
        (e.g. "vehicles") or a family (e.g. "obd"): its tools with one-line summaries."""
        return catalog.index(tools, section)

    @tool
    def describe_tools(names: list[str]) -> dict:
        """Full description and JSON parameter schema of the named tools only (up to 10). Use before run_tool."""
        from mcp.server.mcpserver.tools import Tool as _McpTool

        if isinstance(names, str):
            names = [n.strip() for n in names.split(",") if n.strip()]
        if not names:
            raise ToolFailure("give tool names, e.g. describe_tools([\"modbus_read\"]); find_tools or tool_index lists them")
        if len(names) > 10:
            raise ToolFailure("at most 10 names per call")
        out = []
        for n in names:
            if n not in tools:
                close = catalog.find(tools, n.replace("_", " "), 3)
                raise ToolFailure(f"no tool {n!r}" + (f"; similar: {', '.join(c['name'] for c in close)}" if close else ""))
            fn = tools[n]
            out.append({"name": n, "description": (fn.__doc__ or "").strip(), "parameters": _McpTool.from_function(fn).parameters})
        return {"tools": out}

    @tool
    def run_tool(name: str, arguments: dict | None = None) -> dict:
        """Call any tool by name with a dict of arguments (how tools found with find_tools/tool_index are
        used). Example: run_tool("logix_read", {"connection": "tcp1", "tag": "Counter"})."""
        if name not in tools or name == "run_tool":
            raise ToolFailure(f"no tool {name!r}; find_tools or tool_index lists the names")
        try:
            return tools[name](**(arguments or {}))
        except TypeError as e:
            raise ToolFailure(f"bad arguments for {name}: {e}. describe_tools([{name!r}]) shows the parameters.") from e

    from . import toolsets as toolsets_mod

    tools.groups = {"core": sorted(tools)}
    for group in toolsets_mod.available():
        if toolsets is not None and group not in toolsets:
            continue
        before = set(tools)
        toolsets_mod.register_all(tool, conn, manager, only=[group])
        tools.groups[group] = sorted(set(tools) - before)
    return tools
