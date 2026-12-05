"""Instruments, meters, sensors, field devices and terminal utilities over serial / TCP:
HART, GPIB (Prologix / AR488), XMODEM / YMODEM, DMX512, SDI-12, LIN, IEC 62056-21, M-Bus, Telnet."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..protocols import dmx512, gpib_prologix, hart, iec62056, lin, mbus, sdi12, telnet, xmodem
from ..util import parse_data

TRANSFER_DIR = Path.cwd() / "transfers"
_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.\-]{0,127}")


def _transfer_path(filename: str) -> Path:
    """A file in the transfer folder; no directories, no '..'."""
    if not _NAME.fullmatch(filename or "") or ".." in filename:
        raise ValueError(f"filename {filename!r}: use a plain name (letters, digits, '.', '-', '_'), no folders. Files live in the server's transfers/ folder.")
    return TRANSFER_DIR / filename


def _safe_received_name(name: str) -> str:
    base = re.split(r"[\\/]", name)[-1]
    base = re.sub(r"[^A-Za-z0-9_.\-]", "_", base).lstrip(".") or "received.bin"
    return base.replace("..", "_")[:128]


def _unique(path: Path) -> Path:
    if not path.exists():
        return path
    for i in range(1, 1000):
        p = path.with_name(f"{path.stem}.{i}{path.suffix}")
        if not p.exists():
            return p
    raise ValueError(f"too many files named like {path.name} in transfers/")


def _set_line(c: Any, baudrate: int | None, framing: str | None) -> dict[str, Any] | None:
    """Apply line settings on serial-like transports; TCP sockets are left alone."""
    d = c.transport.describe()
    if "baudrate" not in d:
        return None
    want: dict[str, Any] = {}
    if baudrate and d.get("baudrate") != baudrate:
        want["baudrate"] = baudrate
    if framing and str(d.get("framing")).upper() != framing.upper():
        want["framing"] = framing
    if not want:
        return None
    s = c.transport.configure(**want)
    c.echo = None
    c.note(f"line settings changed for protocol: {want}")
    return s


def register(tool, conn, manager):  # noqa: C901 - one closure per tool keeps them discoverable
    from ..tools import ToolFailure

    hart_long: dict[tuple[str, int], str] = {}
    gpib_ready: set[str] = set()
    dmx_universes: dict[str, dmx512.Universe] = {}
    telnet_sessions: dict[str, telnet.TelnetSession] = {}

    # ================================================================== HART

    def _hart_target(c: Any, connection: str, address: int, long_address: str | None, kw: dict[str, Any]) -> str:
        if long_address:
            return hart.parse_long_address(long_address).hex()
        key = (connection, address)
        if key not in hart_long:
            r = hart.identify(c, address, **kw)
            hart_long[key] = r["decoded"]["long_address"]
        return hart_long[key]

    def _hart_kw(preambles: int, rts_keying: bool, timeout: float, secondary_master: bool) -> dict[str, Any]:
        return {"preambles": preambles, "rts_keying": rts_keying, "timeout": timeout, "primary_master": not secondary_master}

    @tool
    def hart_scan(connection: str, first: int = 0, last: int = 15, timeout: float = 0.8, rts_keying: bool = False, secondary_master: bool = False) -> dict:
        """Find HART devices: sends command 0 (read unique identifier) to polling addresses first..last
        (default 0-15; HART 6/7 allow up to 63) and lists who answers with manufacturer, device type,
        revisions, device id and the long address used by the other hart_ tools.
        Line: 1200 baud 8O1 through a HART modem (set automatically on serial ports). Takes up to
        ~(last-first+1) x timeout seconds. A point-to-point transmitter is normally at address 0.
        rts_keying: for RS-232 modems that transmit only while RTS is on.
        secondary_master: identify as secondary master (use when a primary master, e.g. the DCS, is also on the loop)."""
        c = conn(connection)
        _set_line(c, 1200, "8O1")
        found = hart.scan(c, first, last, timeout=timeout, rts_keying=rts_keying, primary_master=not secondary_master)
        for d in found:
            hart_long[(connection, d["polling_address"])] = d["long_address"]
        out: dict[str, Any] = {"devices": found, "scanned": f"{first}-{last}"}
        if not found:
            out["hint"] = "Nothing answered. Check the 250 ohm loop resistance (230-1100), modem across it or across the transmitter, loop powered, 1200 8O1; try rts_keying=true for RS-232 modems."
        return out

    @tool
    def hart_identify(connection: str, address: int = 0, preambles: int = 5, timeout: float = 1.0, rts_keying: bool = False, secondary_master: bool = False) -> dict:
        """HART command 0 at a polling address (0-63): manufacturer, device type, universal/device/software
        revisions, device id, number of preambles the device wants, and the 5-byte long address.
        Example: hart_identify(connection="serial1", address=0). Line 1200 8O1 (set automatically)."""
        c = conn(connection)
        _set_line(c, 1200, "8O1")
        r = hart.identify(c, address, **_hart_kw(preambles, rts_keying, timeout, secondary_master))
        hart_long[(connection, address)] = r["decoded"]["long_address"]
        return r

    def _hart_cmd(connection: str, command: int, data: bytes, address: int, long_address: str | None, preambles: int, timeout: float, rts_keying: bool, secondary_master: bool, raise_on_error: bool = True) -> dict:
        c = conn(connection)
        _set_line(c, 1200, "8O1")
        kw = _hart_kw(preambles, rts_keying, timeout, secondary_master)
        target = _hart_target(c, connection, address, long_address, kw) if command != 0 or long_address else address
        return hart.transact(c, command, data, target, raise_on_error=raise_on_error, **kw)

    @tool
    def hart_read_pv(connection: str, address: int = 0, long_address: str | None = None, preambles: int = 5, timeout: float = 1.0, rts_keying: bool = False, secondary_master: bool = False) -> dict:
        """HART command 1: primary variable with its engineering unit (e.g. 12.34 kPa).
        Address by polling address (the long address is learned with command 0 first) or give
        long_address as 10 hex digits from hart_identify. Also returns field device status flags."""
        return _hart_cmd(connection, 1, b"", address, long_address, preambles, timeout, rts_keying, secondary_master)

    @tool
    def hart_read_variables(connection: str, address: int = 0, long_address: str | None = None, percent_of_range: bool = True, preambles: int = 5, timeout: float = 1.0, rts_keying: bool = False, secondary_master: bool = False) -> dict:
        """HART command 3: loop current (mA) and the dynamic variables PV, SV, TV, QV with units;
        plus command 2 (loop current and percent of range) when percent_of_range is true.
        Example: hart_read_variables(connection="serial1")."""
        r = _hart_cmd(connection, 3, b"", address, long_address, preambles, timeout, rts_keying, secondary_master)
        if percent_of_range:
            try:
                r2 = _hart_cmd(connection, 2, b"", address, long_address, preambles, timeout, rts_keying, secondary_master)
                r["command_2"] = r2.get("decoded")
            except hart.HartError as e:
                r["command_2_error"] = str(e)
        return r

    @tool
    def hart_read_tag(connection: str, address: int = 0, long_address: str | None = None, message: bool = True, preambles: int = 5, timeout: float = 1.0, rts_keying: bool = False, secondary_master: bool = False) -> dict:
        """HART command 13 (tag, descriptor, date) and command 12 (32-character message), decoded from
        packed ASCII. Useful to confirm which instrument on a multidrop loop you are talking to."""
        r = _hart_cmd(connection, 13, b"", address, long_address, preambles, timeout, rts_keying, secondary_master)
        out = {"tag_descriptor_date": r.get("decoded"), "device_status": r["device_status"]}
        if message:
            m = _hart_cmd(connection, 12, b"", address, long_address, preambles, timeout, rts_keying, secondary_master)
            out["message"] = (m.get("decoded") or {}).get("message")
        return out

    @tool
    def hart_read_status(connection: str, address: int = 0, long_address: str | None = None, preambles: int = 5, timeout: float = 1.0, rts_keying: bool = False, secondary_master: bool = False) -> dict:
        """HART command 48 (read additional device status): device-specific status bytes, extended
        device status (maintenance required, failure, out of specification ...), operating mode.
        Read it when the field device status says "more status available"."""
        return _hart_cmd(connection, 48, b"", address, long_address, preambles, timeout, rts_keying, secondary_master)

    @tool
    def hart_command(connection: str, command: int, data: str = "", address: int = 0, long_address: str | None = None, preambles: int = 5, timeout: float = 1.0, rts_keying: bool = False, secondary_master: bool = False) -> dict:
        """Send any HART command (0-255) with request data in hex and return the response code, field
        device status and the reply data (decoded for commands 0, 1, 2, 3, 12, 13, 48).
        Error response codes are returned, not raised. CAUTION: write commands (e.g. 6 polling
        address, 17-19 tag/message, 35-45 range/trim/fixed current) change the device and can move
        the 4-20 mA output the control system sees: put the loop in manual first."""
        payload = parse_data(data, "hex") if data else b""
        return _hart_cmd(connection, command, payload, address, long_address, preambles, timeout, rts_keying, secondary_master, raise_on_error=False)

    @tool
    def hart_decode(frame: str) -> dict:
        """Decode HART frames from hex (as captured from a loop): preambles, frame type, address,
        command, response code, device status, data and checksum check. No connection needed."""
        frames = hart.find_frames(parse_data(frame, "hex"))
        out = []
        for f in frames:
            item = {k: v for k, v in f.items() if k not in ("data", "raw", "end", "type")}
            item["data"] = f["data"].hex(" ")
            if "response_code" in f:
                item["response"] = hart.decode_response_code(f["response_code"])
                item["device_status_flags"] = hart.decode_device_status(f["device_status"])
                dec = hart.DECODERS.get(f["command"])
                if dec and f["data"] and not item["response"].get("communication_error"):
                    try:
                        item["decoded"] = dec(f["data"])
                    except hart.HartError as e:
                        item["decode_error"] = str(e)
            out.append(item)
        if not out:
            raise ToolFailure("no HART frame found (needs at least 2 x 0xFF preamble, delimiter 02/06/01/82/86/81)")
        return {"frames": out}

    # ================================================================== GPIB (Prologix / AR488)

    def _gpib(connection: str) -> Any:
        c = conn(connection)
        if connection not in gpib_ready:
            gpib_prologix.setup(c)
            gpib_ready.add(connection)
        return c

    @tool
    def gpib_setup(connection: str, eos: str = "lf", eoi: bool = True, read_timeout_ms: int = 500) -> dict:
        """Initialise a Prologix GPIB-USB / GPIB-ETHERNET (or AR488) controller: ++mode 1 (controller),
        ++auto 0, ++eos (terminator added to commands: lf, crlf, cr, none), ++eoi, ++read_tmo_ms, and
        returns ++ver. Open the controller first with open_serial (GPIB-USB: any baud, e.g. 115200
        8N1; AR488 default 115200) or open_tcp(host, 1234) for GPIB-ETHERNET. The other gpib_ tools
        call this automatically the first time."""
        r = gpib_prologix.setup(conn(connection), eos, eoi, read_timeout_ms)
        gpib_ready.add(connection)
        return r

    @tool
    def gpib_query(connection: str, address: int, command: str, read: bool | None = None, timeout: float = 2.0) -> dict:
        """Send a command to the GPIB instrument at `address` (0-30) through the controller and, for
        queries (command contains '?', or read=true), read the reply with ++read eoi.
        Examples: gpib_query(connection, 22, "*IDN?"); gpib_query(connection, 5, "MEAS:VOLT:DC?");
        gpib_query(connection, 5, "*RST") (no read). Old non-SCPI instruments (e.g. HP 3478A) use
        their own command sets: check the manual."""
        return gpib_prologix.query(_gpib(connection), address, command, read, timeout)

    @tool
    def gpib_control(connection: str, action: str, address: int | None = None) -> dict:
        """Controller actions: clr (Selected Device Clear), spoll (serial poll: status byte with
        MAV/RQS/ESB bits), loc (return to local front-panel control), ifc (Interface Clear),
        trg (Group Execute Trigger), ver (controller version), rst (reboot controller, ~6 s).
        address applies to clr, loc, trg and spoll."""
        return gpib_prologix.control(_gpib(connection), action, address)

    @tool
    def gpib_scan(connection: str, first: int = 1, last: int = 30, probe: str = "*IDN?", timeout: float = 0.6) -> dict:
        """Ask every GPIB address first..last for *IDN? (or `probe`) and list who answers. Takes about
        (last-first+1) x timeout seconds. Address 0 is usually the controller itself.
        Instruments that do not understand *IDN? stay silent: try probe "ID?" for older HP gear."""
        found = gpib_prologix.scan(_gpib(connection), first, last, probe, timeout)
        out: dict[str, Any] = {"instruments": found, "scanned": f"{first}-{last}"}
        if not found:
            out["hint"] = "Nothing answered. Check the GPIB cable, instrument power, that its interface is set to GPIB (not RS-232), and that the controller is in controller mode (gpib_setup)."
        return out

    # ================================================================== XMODEM / YMODEM

    def _progress(c: Any):
        def cb(st: dict[str, Any]) -> None:
            if st["blocks"] and st["blocks"] % 64 == 0:
                c.note(f"transfer: {st['blocks']} blocks, {st['bytes']} bytes, {st['retries']} retries")

        return cb

    @tool
    def xmodem_list_files() -> dict:
        """List the files in the server's transfers/ folder (the only place xmodem_/ymodem_ tools read
        from and write to)."""
        TRANSFER_DIR.mkdir(parents=True, exist_ok=True)
        return {"folder": str(TRANSFER_DIR), "files": [{"name": p.name, "bytes": p.stat().st_size} for p in sorted(TRANSFER_DIR.iterdir()) if p.is_file()]}

    @tool
    def xmodem_send(connection: str, filename: str, block_size: int = 128, mode: str = "auto", start_timeout: float = 60.0) -> dict:
        """Send a file from the server's transfers/ folder with XMODEM (firmware/config loading into
        older equipment). Start the device's XMODEM receive first, then call this; it waits up to
        start_timeout s for the receiver's NAK (checksum) or 'C' (CRC). block_size 1024 = XMODEM-1K
        (CRC only). mode: auto (follow receiver), crc, checksum.
        Line: 8 data bits, no XON/XOFF, no echo; any baud the device uses. Result: blocks, retries,
        throughput and an event list. CAUTION: interrupting a firmware load can brick a device."""
        p = _transfer_path(filename)
        if not p.is_file():
            raise ToolFailure(f"{filename} not found in {TRANSFER_DIR} (use xmodem_list_files)")
        c = conn(connection)
        c.note(f"XMODEM send {filename} ({p.stat().st_size} bytes)")
        r = xmodem.send(c, p.read_bytes(), block_size, mode, start_timeout, progress=_progress(c))
        return {"file": filename, **r}

    @tool
    def xmodem_receive(connection: str, filename: str, mode: str = "crc", start_timeout: float = 60.0, strip_padding: bool = False, overwrite: bool = False, max_bytes: int = 16 * 1024 * 1024) -> dict:
        """Receive a file with XMODEM into the server's transfers/ folder. Call this, then start the
        send on the device (it needs our 'C'/NAK within its own timeout, often 60 s). mode: crc,
        checksum, auto (CRC then checksum). XMODEM has no file length, so the file ends with 0x1A
        padding unless strip_padding=true (which also removes real trailing 0x1A bytes)."""
        p = _transfer_path(filename)
        if p.exists() and not overwrite:
            raise ToolFailure(f"{filename} already exists in transfers/; pass overwrite=true or another name")
        c = conn(connection)
        data, r = xmodem.receive(c, mode, start_timeout, strip_padding=strip_padding, max_bytes=max_bytes, progress=_progress(c))
        TRANSFER_DIR.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return {"file": filename, "saved": str(p), "bytes": len(data), **r}

    @tool
    def ymodem_send(connection: str, filenames: list[str], start_timeout: float = 60.0, block_size: int = 1024) -> dict:
        """Send one or more files from transfers/ in a YMODEM batch (file name and size go in block 0,
        so the receiver knows the exact length). Start the device's YMODEM receive first."""
        files = []
        for name in filenames:
            p = _transfer_path(name)
            if not p.is_file():
                raise ToolFailure(f"{name} not found in {TRANSFER_DIR}")
            files.append((name, p.read_bytes()))
        c = conn(connection)
        c.note(f"YMODEM send {', '.join(filenames)}")
        return xmodem.ymodem_send(c, files, start_timeout, block_size=block_size, progress=_progress(c))

    @tool
    def ymodem_receive(connection: str, start_timeout: float = 60.0, overwrite: bool = False, max_bytes: int = 16 * 1024 * 1024) -> dict:
        """Receive a YMODEM batch into transfers/. File names from the sender are reduced to a plain
        name; existing files get a numeric suffix unless overwrite=true."""
        c = conn(connection)
        files, r = xmodem.ymodem_receive(c, start_timeout, max_bytes=max_bytes, progress=_progress(c))
        TRANSFER_DIR.mkdir(parents=True, exist_ok=True)
        saved = []
        for f in files:
            p = TRANSFER_DIR / _safe_received_name(f["name"])
            if not overwrite:
                p = _unique(p)
            p.write_bytes(f["data"])
            saved.append({"sent_name": f["name"], "saved": str(p), "bytes": len(f["data"])})
        return {"saved": saved, **r}

    # ================================================================== DMX512

    def _universe(connection: str) -> dmx512.Universe:
        return dmx_universes.setdefault(connection, dmx512.Universe())

    @tool
    def dmx_send(
        connection: str,
        channels: dict[str, int] | None = None,
        values: list[int] | None = None,
        start_channel: int = 1,
        frames: int = 1,
        hold_s: float | None = None,
        universe_size: int | None = None,
        adapter: str = "open",
        break_method: str = "condition",
        refresh_hz: float = 30.0,
    ) -> dict:
        """Set DMX512 channel levels (0-255) and transmit. The 512-channel universe is remembered per
        connection, so later calls change only the channels given.
        channels: {"1": 255, "5": 128}; or values [255, 0, 128] starting at start_channel.
        frames: packets to send; hold_s: keep sending for this many seconds instead (max 600).
        Fixtures expect a continuous stream; after the call ends many hold the last look, some go
        dark after ~1 s (fixture "loss of signal" setting).
        adapter: open = FTDI USB-RS485 / Enttec Open DMX (PC makes the timing; line set to 250000 8N2);
        pro = Enttec DMX USB Pro (adapter makes the timing and repeats by itself).
        break_method (open): condition (default), control, baud (90 kbaud 0x00 trick).
        Timing note: with USB adapters the break and mark-after-break are ms-long instead of ~100 us;
        DMX allows that, but refresh drops and strict fixtures may flicker. A Pro adapter avoids it.
        universe_size: slots per packet (default 512; fewer = faster refresh)."""
        u = _universe(connection)
        if universe_size:
            u.resize(universe_size)
        if channels:
            for k, v in channels.items():
                u.set(int(k), [int(v)])
        if values:
            u.set(start_channel, [int(v) for v in values])
        c = conn(connection)
        r = dmx512.transmit(c, bytes(u.levels), frames=frames, hold_s=hold_s, adapter=adapter, break_method=break_method, refresh_hz=refresh_hz)
        r["nonzero_channels"] = {str(i + 1): v for i, v in enumerate(u.levels) if v}
        return r

    @tool
    def dmx_blackout(connection: str, frames: int = 5, adapter: str = "open") -> dict:
        """Set every DMX channel to 0 and send `frames` packets."""
        u = _universe(connection)
        u.levels[:] = bytes(len(u.levels))
        return dmx512.transmit(conn(connection), bytes(u.levels), frames=frames, adapter=adapter)

    @tool
    def dmx_get(connection: str) -> dict:
        """Current remembered DMX levels for this connection (non-zero channels only)."""
        u = _universe(connection)
        return {"universe_size": len(u.levels), "nonzero_channels": {str(i + 1): v for i, v in enumerate(u.levels) if v}}

    # ================================================================== SDI-12

    def _sdi(connection: str, line: str, retries: int = 2) -> sdi12.Sdi12:
        return sdi12.Sdi12(conn(connection), line=line, retries=retries)

    @tool
    def sdi12_command(connection: str, command: str, line: str = "direct", timeout: float = 0.5) -> dict:
        """Send one raw SDI-12 command and return the reply line. Examples: "0!" (acknowledge),
        "0I!" (identify), "?!" (address query, single sensor only), "0M!", "0D0!", "0XYZ!" (extended).
        line: direct = USB-serial + SDI-12 level circuit (sets 1200 7E1, sends the 12 ms break,
        removes the echo); adapter = dedicated SDI-12 USB adapter that takes text commands and makes
        the break itself (leaves the line settings as opened, often 9600 8N1)."""
        s = _sdi(connection, line)
        reply = s.command(command, timeout=timeout)
        return {"command": command, "reply": reply, "log": s.log, **({} if reply else {"hint": "no reply; " + s._silent(command[0] if command[0] != "?" else "?")})}

    @tool
    def sdi12_identify(connection: str, address: str = "0", line: str = "direct") -> dict:
        """SDI-12 aI!: SDI-12 version, vendor, model, model version and serial/optional field."""
        return _sdi(connection, line).identify(address)

    @tool
    def sdi12_measure(connection: str, address: str = "0", kind: str = "M", index: int = 0, crc: bool = False, line: str = "direct") -> dict:
        """Take an SDI-12 measurement and collect the values.
        kind M: aM! (or aM1!..aM9! with index), waits the announced time or the sensor's service
        request, then reads aD0!, aD1!... until all values are in.
        kind C: concurrent aC! (waits the announced time, no service request).
        kind R: continuous aR0!..aR9! (values immediately). kind V: verification.
        crc=true uses aMC!/aCC!/aRC0! and checks the 3-character CRC-16 on each data reply.
        The call blocks for the sensor's measurement time (ttt seconds, up to 999)."""
        return _sdi(connection, line).measure(address, kind, index, crc)

    @tool
    def sdi12_scan(connection: str, addresses: str = "0123456789", line: str = "direct") -> dict:
        """Find SDI-12 sensors: sends a! to each address character (default 0-9; add a-z, A-Z for
        larger buses) and identifies those that answer."""
        found = _sdi(connection, line, retries=0).scan(addresses)
        return {"sensors": found, "scanned": addresses}

    @tool
    def sdi12_change_address(connection: str, old: str, new: str, line: str = "direct") -> dict:
        """SDI-12 aAb!: change a sensor's address from `old` to `new` (one character 0-9, a-z, A-Z).
        Use ?! first if the current address is unknown (only one sensor connected)."""
        return _sdi(connection, line).change_address(old, new)

    @tool
    def sdi12_query_address(connection: str, line: str = "direct") -> dict:
        """SDI-12 ?!: ask the (single) sensor on the bus for its address."""
        return {"address": _sdi(connection, line).query_address()}

    # ================================================================== LIN

    def _master(connection: str, baudrate: int | None, break_method: str) -> lin.LinMaster:
        return lin.LinMaster(conn(connection), baudrate, break_method)

    @tool
    def lin_frame(connection: str, frame_id: int, data: str | None = None, length: int | None = None, checksum: str = "enhanced", baudrate: int | None = None, break_method: str = "condition", timeout: float = 0.1) -> dict:
        """Act as LIN master for one frame: break + sync 0x55 + protected id. Without `data`, read
        the slave response (length data bytes, default from the id: 0-31 -> 2, 32-47 -> 4, 48-63 -> 8)
        and check its checksum. With `data` (hex, 1-8 bytes) the master publishes the response.
        checksum: enhanced (LIN 2.x, covers the PID) or classic (LIN 1.x); ids 0x3C/0x3D always classic.
        baudrate: e.g. 19200, 10417, 9600 (8N1); default = current port setting.
        Needs a UART + LIN transceiver (12 V supply) or a USB-LIN adapter that passes bytes and breaks.
        break_method: condition, control or baud (sends 0x00 at baud*9/13)."""
        payload = parse_data(data, "hex") if data else None
        return _master(connection, baudrate, break_method).frame(frame_id, payload, length, checksum != "classic", timeout)

    @tool
    def lin_diagnostic(connection: str, nad: int, sid: int, data: str = "", baudrate: int | None = None, break_method: str = "condition") -> dict:
        """LIN diagnostic request/response: master request frame 0x3C with [NAD, PCI, SID, data...]
        (padded with 0xFF), then a slave response header 0x3D; decodes NAD, RSID or negative response.
        nad 0x7F = broadcast/wildcard. Example: lin_diagnostic(conn, 0x7F, 0xB2, "00 FF 7F FF FF")
        = ReadByIdentifier product id. CAUTION: AssignNAD (0xB0), AssignFrameId (0xB1/0xB7),
        SaveConfiguration (0xB6) change the node's configuration."""
        return _master(connection, baudrate, break_method).diagnostic(nad, sid, parse_data(data, "hex") if data else b"")

    @tool
    def lin_read_product_id(connection: str, nad: int = 0x7F, baudrate: int | None = None, break_method: str = "condition") -> dict:
        """LIN ReadByIdentifier (SID 0xB2, identifier 0): the node's supplier id, function id and variant.
        nad 0x7F asks any node (use only with one node on the bus)."""
        return _master(connection, baudrate, break_method).read_by_identifier(nad, 0)

    @tool
    def lin_sniff(connection: str, seconds: float = 2.0, baudrate: int | None = None) -> dict:
        """Listen on a LIN bus (another master is running it) and decode frames: id, data, checksum
        model (classic/enhanced) and diagnostic frames. Breaks show as 0x00 bytes in the stream.
        Set the bus baud rate (19200 / 10417 / 9600) with baudrate or configure_serial first."""
        c = conn(connection)
        if baudrate:
            _set_line(c, baudrate, "8N1")
        c.flush_input()
        data = c.read(timeout=seconds, idle=None)
        frames = lin.find_frames(data)
        ids: dict[str, int] = {}
        for f in frames:
            ids[f["id"]] = ids.get(f["id"], 0) + 1
        out: dict[str, Any] = {"bytes": len(data), "frames": frames[:100], "id_counts": ids}
        if data and not frames:
            out["hint"] = "bytes received but no LIN header (00 55 PID) found: check baud rate; some adapters drop the 0x00 break byte."
        return out

    @tool
    def lin_decode(data: str) -> dict:
        """Decode LIN frames from captured hex (00 55 PID data... checksum). No connection needed."""
        return {"frames": lin.find_frames(parse_data(data, "hex"))}

    # ================================================================== IEC 62056-21

    @tool
    def iec62056_readout(connection: str, address: str = "", baud_switch: bool = True, max_baud: int = 9600, wakeup: bool = False, timeout: float = 60.0) -> dict:
        """Read an electricity/heat/gas meter through an IEC 62056-21 optical probe (or 20 mA/RS-485
        port): sends "/?!" at 300 baud 7E1, gets the identification (manufacturer, baud capability),
        acknowledges with a baud change (mode C, up to max_baud and the meter's limit), and returns the
        data readout lines parsed as OBIS codes with values and units (e.g. 1.8.0 = active energy
        import total in kWh), plus the BCC check.
        address: meter address for multi-drop buses (usually empty). wakeup: send the NUL wake-up
        string first (battery meters). baud_switch=false stays at 300 baud (slow: ~30 characters/s).
        Programming mode (passwords, writes) is intentionally not offered."""
        return iec62056.readout(conn(connection), address, baud_switch, max_baud, wakeup=wakeup, timeout=timeout)

    @tool
    def iec62056_parse(text: str) -> dict:
        """Parse IEC 62056-21 readout text (lines like "1.8.0(001234.567*kWh)") into OBIS codes,
        values, units and meanings. No connection needed."""
        return {"items": iec62056.parse_data_lines(text.replace("\\r\\n", "\n").replace("\\n", "\n"))}

    # ================================================================== M-Bus

    def _mbus_line(c: Any, baudrate: int | None) -> None:
        _set_line(c, baudrate, "8E1")

    @tool
    def mbus_scan(connection: str, first: int = 0, last: int = 250, baudrate: int | None = None, timeout: float = 0.3) -> dict:
        """Scan wired M-Bus primary addresses first..last with SND_NKE and list those that ACK (0xE5).
        "garbled" addresses got a damaged reply (two meters with the same address, or line problems).
        Line: 8E1 (set automatically) at the bus speed (2400 typical, 300 factory default; pass baudrate).
        A full scan 0-250 takes about 250 x timeout seconds."""
        c = conn(connection)
        _mbus_line(c, baudrate)
        r = mbus.scan_primary(c, first, last, timeout)
        if not r["found"] and not r["garbled"]:
            r["hint"] = "No meter answered. Try the other baud rate (300 / 2400 / 9600), check bus power from the level converter, or use mbus_scan_secondary for meters left at address 0 with others."
        return r

    @tool
    def mbus_read(connection: str, address: int | None = None, secondary_id: str | None = None, baudrate: int | None = None, reset: bool = True, timeout: float = 1.5) -> dict:
        """Read a wired M-Bus meter (REQ_UD2 -> RSP_UD) and decode it: identification number,
        manufacturer (3 letters), medium, status, and every data record (energy Wh/J, volume m3,
        power, flow, flow/return temperatures, date/time, fabrication number ...) with storage
        number, tariff and function. Follows "more records" telegrams.
        address: primary 0-250 (254 = whoever is on the bus, one meter only); or secondary_id
        (8 digits printed on the meter) to select by secondary addressing.
        Line: 8E1 at 2400 baud typically (pass baudrate to change)."""
        c = conn(connection)
        _mbus_line(c, baudrate)
        return mbus.read_meter(c, address, secondary_id, reset, timeout=timeout)

    @tool
    def mbus_select(connection: str, secondary_id: str, manufacturer: str | None = None, baudrate: int | None = None) -> dict:
        """Select a meter by secondary address (8-digit id, 'F' or '*' as wildcard digits, optional
        3-letter manufacturer). Returns selected / none / collision. After 'selected', the meter
        answers at primary address 253."""
        c = conn(connection)
        _mbus_line(c, baudrate)
        return {"secondary_id": secondary_id, "result": mbus.select_secondary(c, secondary_id, manufacturer)}

    @tool
    def mbus_scan_secondary(connection: str, baudrate: int | None = None, max_selects: int = 400, timeout: float = 0.5) -> dict:
        """Find meters by secondary address with a wildcard search over the 8 id digits (finds meters
        that share a primary address, e.g. all at 0). Can take a few minutes on big buses."""
        c = conn(connection)
        _mbus_line(c, baudrate)
        return mbus.scan_secondary(c, timeout=timeout, max_selects=max_selects)

    @tool
    def mbus_set_primary_address(connection: str, address: int, new_address: int, baudrate: int | None = None) -> dict:
        """Change a meter's primary address (SND_UD, CI 0x51, DIF 0x01 VIF 0x7A). Use with only that
        meter at `address` (or 254 with a single meter on the bus). CAUTION: changes the meter config."""
        if not 1 <= new_address <= 250:
            raise ToolFailure("new_address must be 1-250")
        c = conn(connection)
        _mbus_line(c, baudrate)
        f = mbus.long_frame(mbus.SND_UD, address, 0x51, bytes([0x01, 0x7A, new_address]))
        r = c.transact(f, timeout=0.5, complete=lambda b: b[:1] == b"\xe5", strip_echo=True, idle=None)
        ok = r["rx"].lstrip(b"\x00\xff")[:1] == b"\xe5"
        if not ok:
            raise ToolFailure(f"meter did not acknowledge the address change (reply {r['rx'].hex(' ') or 'none'})")
        return {"address": address, "new_address": new_address, "acknowledged": True, "next": f"mbus_read(address={new_address}) to confirm"}

    @tool
    def mbus_decode(frame: str) -> dict:
        """Decode an M-Bus telegram from hex (long frame RSP_UD, short frame, or E5). No connection needed.
        Example: "68 1F 1F 68 08 02 72 78 56 34 12 24 40 01 07 55 00 00 00 03 13 15 31 00 ... 16"."""
        return mbus.decode_hex(parse_data(frame, "hex"))

    # ================================================================== Telnet

    @tool
    def telnet_transact(
        connection: str,
        text: str | None = None,
        timeout: float = 2.0,
        until: str | None = None,
        idle: float = 0.3,
        line_ending: str = "\r\n",
        accept_remote: list[str] | None = None,
        accept_local: list[str] | None = None,
    ) -> dict:
        """Talk to a telnet console or serial device server over a TCP connection (open_tcp host 23 or the
        server's port): answers and strips telnet negotiation (IAC DO/DONT/WILL/WONT/SB) and returns clean
        text. Send `text` (line_ending appended) or omit it to just read the banner/prompt.
        until: stop when this text appears (e.g. "login:" or "> "); otherwise stop after `idle` s quiet.
        Default refuses every option. accept_remote: options the server may enable (e.g. ["ECHO","SGA"]
        for character-mode servers); accept_local: options we enable on request (["NAWS","TTYPE"]).
        Negotiation state persists per connection. For RFC 2217 serial servers, open them with
        open_serial("rfc2217://host:port") instead: pyserial handles that protocol."""
        c = conn(connection)
        s = telnet_sessions.get(connection)
        if s is None:
            s = telnet_sessions[connection] = telnet.TelnetSession(accept_remote, accept_local)
        else:
            if accept_remote is not None:
                s.accept_remote = telnet._codes(accept_remote)
            if accept_local is not None:
                s.accept_local = telnet._codes(accept_local)
        before = len(s.log)
        r = telnet.exchange(c, s, text, line_ending.encode().decode("unicode_escape") if "\\" in line_ending else line_ending, timeout, until, idle)
        r["negotiation"] = s.log[before:]
        r["options"] = {"server_enabled": [telnet.opt_name(o) for o, v in s.remote.items() if v], "we_enabled": [telnet.opt_name(o) for o, v in s.local.items() if v]}
        if not r["text"] and not r["negotiation"]:
            r["hint"] = "nothing received; the server may wait for Enter (send text=\"\") or the port is not a telnet service"
        return r

