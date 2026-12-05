"""Legacy serial PLC and drive protocols: Omron Host Link, Mitsubishi FX programming port and
computer link, Siemens 3964R/RK 512 and PPI, Danfoss FC, J1708/J1587, Mitsubishi inverter protocol.

Every tool takes `connection` (the id from open_serial) and uses that connection's current
line settings: set baud and framing with open_serial / configure_serial first.
"""

from __future__ import annotations

from typing import Any

from ..protocols import danfoss_fc, fxport, hostlink, j1708, mitsu_inverter, ppi, siemens3964r
from ..protocols.serial_exchange import line_settings
from ..tools import ToolFailure
from ..util import parse_data


def _need_confirm(confirm: bool, what: str) -> None:
    if not confirm:
        raise ToolFailure(
            f"{what} can move machinery or change how the machine runs. Ask the user to confirm that it is safe "
            "(people and equipment clear, they know what it will do), then call again with confirm=true."
        )


def register(tool, conn, manager) -> None:  # noqa: C901 - one flat list of tools
    # ================================================================== Omron Host Link

    @tool
    def hostlink_read(connection: str, area: str = "DM", address: int = 0, count: int = 1, unit: int = 0, timeout: float = 1.0) -> dict:
        """Read words from an Omron PLC over Host Link C-mode (CPM, CQM1, C200H, CP1E/CP1L/CP1H, CJ1/CJ2, CS1).
        area: DM (header RD), CIO/IR (RR), HR (RH), LR (RL), AR (RJ), TC (RC, timer/counter present values).
        address: first word (decimal, 0-9999); count: number of words (long reads use multi-frame replies).
        unit: Host Link unit number 0-31 (PLC default 0).
        Line settings: PLC default 9600 7E2 (7 data bits, even parity, 2 stop bits); the port must be in Host Link mode.
        Example: hostlink_read(conn, "DM", 100, 10). Values are returned as unsigned 16-bit numbers (BCD for many C-series counters)."""
        c = hostlink.HostLinkClient(conn(connection), unit, timeout)
        vals = c.read(area, address, count)
        return {"area": area.upper(), "address": address, "values": vals, "hex": [f"{v:04X}" for v in vals]}

    @tool
    def hostlink_write(connection: str, area: str, address: int, values: list[int], unit: int = 0, timeout: float = 1.0) -> dict:
        """Write words to an Omron PLC over Host Link C-mode (WD for DM, WR CIO, WH HR, WL LR, WJ AR, WC timer/counter PV).
        Writing CIO/HR words can switch outputs and change what the program does: confirm with the user what the
        address is used for before writing. Many CPUs refuse writes in RUN mode (end code 01): MONITOR mode allows them.
        Line: default 9600 7E2. Example: hostlink_write(conn, "DM", 100, [1, 2, 3])."""
        return hostlink.HostLinkClient(conn(connection), unit, timeout).write(area, address, values)

    @tool
    def hostlink_status(connection: str, unit: int = 0, timeout: float = 1.0) -> dict:
        """Omron Host Link MS (status read): status word, best-effort operating mode, and the PLC's message if any.
        Harmless; a good first command to check wiring and settings (default 9600 7E2, unit 0)."""
        return hostlink.HostLinkClient(conn(connection), unit, timeout).status()

    @tool
    def hostlink_set_mode(connection: str, mode: str, unit: int = 0, confirm: bool = False) -> dict:
        """Change the Omron PLC operating mode with Host Link SC: PROGRAM (stops the program, outputs go off),
        MONITOR or RUN (starts the program: machinery can move). Requires confirm=true after the user agreed."""
        _need_confirm(confirm, f"Switching the PLC to {mode.upper()}")
        return hostlink.HostLinkClient(conn(connection), unit).set_mode(mode)

    @tool
    def hostlink_test(connection: str, text: str = "WIREPILOT TEST", unit: int = 0, timeout: float = 1.0) -> dict:
        """Host Link TS (test): the PLC sends the text back. Checks the link without touching memory.
        On a line that echoes (2-wire RS-485) an echo alone also looks like a pass: use hostlink_status to be sure."""
        return hostlink.HostLinkClient(conn(connection), unit, timeout).test(text)

    @tool
    def hostlink_command(connection: str, header: str, text: str = "", unit: int = 0, end_code: bool = True, timeout: float = 1.0) -> dict:
        """Send any Host Link C-mode command: '@' unit header text FCS '*' CR is built for you (multi-frame handled).
        header: two letters, e.g. "RD", "RG", "MM" (model read), "RE" (EM read). text: the command's text field.
        end_code: false for commands whose reply has no end code (TS). Returns the reply data text.
        Some header codes write memory or change modes: check what the command does first."""
        r = hostlink.HostLinkClient(conn(connection), unit, timeout).command(header, text, end_code)
        return {"header": r["header"], "end_code": r.get("end_code"), "data": r["data"], "frames": r["frames"]}

    @tool
    def hostlink_fins_read(connection: str, area: str = "DM", address: int = 0, count: int = 1, unit: int = 0, timeout: float = 1.0) -> dict:
        """Read words with FINS 01 01 sent over Host Link (header FA), CS/CJ/CP-series CPUs only.
        area: DM, CIO, WR, HR, AR, TIM/CNT (present values), EM (current bank). Same line settings as Host Link (default 9600 7E2).
        Use this when C-mode cannot reach an area (WR, EM) or for addresses above 9999."""
        vals = hostlink.HostLinkClient(conn(connection), unit, timeout).fins_read(area, address, count)
        return {"area": area.upper(), "address": address, "values": vals}

    @tool
    def hostlink_fins_write(connection: str, area: str, address: int, values: list[int], unit: int = 0, timeout: float = 1.0) -> dict:
        """Write words with FINS 01 02 over Host Link (CS/CJ/CP). Writing CIO/WR/HR can switch outputs: confirm with the user first."""
        return hostlink.HostLinkClient(conn(connection), unit, timeout).fins_write(area, address, values)

    @tool
    def hostlink_fins_status(connection: str, unit: int = 0, timeout: float = 1.0) -> dict:
        """CPU identity and state over FINS-over-Host-Link: controller data read (05 01, model and version) and
        controller status read (06 01: run/stop, PROGRAM/MONITOR/RUN, error flags and message). CS/CJ/CP only."""
        c = hostlink.HostLinkClient(conn(connection), unit, timeout)
        out: dict[str, Any] = {"status": c.fins_controller_status()}
        try:
            out["controller"] = c.fins_controller_data()
        except hostlink.HostLinkError as e:
            out["controller_error"] = str(e)
        return out

    # ================================================================== Mitsubishi FX programming port

    @tool
    def fx_enq(connection: str, timeout: float = 1.0) -> dict:
        """Check the link to a Mitsubishi FX PLC programming port: sends ENQ, expects ACK.
        Line: 9600 7E1 (7 data bits, even parity, 1 stop). Cable: USB-SC09-FX (RS-422 mini-DIN 8),
        FX-USB-AW, or the COM port of an FX3U-USB-BD."""
        return fxport.FxPortClient(conn(connection), timeout).enq()

    @tool
    def fx_read(connection: str, device: str, count: int = 1, timeout: float = 1.0) -> dict:
        """Read FX PLC devices over the programming port (FX0N/FX1S/FX1N/FX2N/FX3U, 9600 7E1).
        device: D100 (data register), T5 / C10 (present values; C200+ are 32-bit), M8000, X17, Y0, S0 (bits;
        X and Y numbers are octal). count: number of words or bits. D1024 and above use the extended E00
        command (unverified on hardware). Example: fx_read(conn, "D0", 4)."""
        return fxport.FxPortClient(conn(connection), timeout).read(device, count)

    @tool
    def fx_write(connection: str, device: str, values: list[int], timeout: float = 1.0) -> dict:
        """Write word devices (D, T, C present values) on an FX PLC through the programming port (9600 7E1).
        Data registers often hold setpoints, recipes or positions: confirm with the user what the register does.
        Example: fx_write(conn, "D100", [1500])."""
        return fxport.FxPortClient(conn(connection), timeout).write_words(device, values)

    @tool
    def fx_force(connection: str, device: str, on: bool, confirm: bool = False, timeout: float = 1.0) -> dict:
        """Force a bit device ON or OFF on an FX PLC through the programming port (commands '7' / '8').
        device: Y0 (output, octal numbering), M100, S0, ... Forcing outputs moves machinery: confirm with the user,
        then call with confirm=true. The program may overwrite the bit on its next scan."""
        _need_confirm(confirm, f"Forcing {device} {'ON' if on else 'OFF'}")
        return fxport.FxPortClient(conn(connection), timeout).force(device, on)

    @tool
    def fx_link_read(connection: str, device: str, count: int = 1, station: int = 0, bits: bool = False, format: int = 1, wait: int = 0, sum_check: bool = True, timeout: float = 1.0) -> dict:
        """Read from an FX PLC with the computer link / dedicated protocol (FX-485-BD, FX2N/FX3U-485-BD, FX-485ADP; RS-485).
        bits=false: WR word read (D, TN/CN present values; for X/Y/M one word = 16 bits); bits=true: BR bit read.
        device: D0100 or D100 (padded for you), X0017 (octal), M0012, TN005. station: 0-15 (D8121).
        format 1 or 4 (format 4 ends frames with CR LF), sum_check per D8120. Line settings come from D8120 /
        PLC parameters, commonly 9600 7E1. Example: fx_link_read(conn, "D100", 2, station=0)."""
        c = fxport.FxLinkClient(conn(connection), station, fmt=format, wait=wait, sum_check=sum_check, timeout=timeout)
        if bits:
            return {"device": device, "bits": c.read_bits(device, count)}
        return {"device": device, "values": c.read_words(device, count)}

    @tool
    def fx_link_write(connection: str, device: str, values: list[int], station: int = 0, bits: bool = False, format: int = 1, wait: int = 0, sum_check: bool = True, timeout: float = 1.0) -> dict:
        """Write with the FX computer link protocol: WW word write, or BW bit write when bits=true (values are 0/1).
        Writing Y or M bits can switch outputs: confirm with the user before writing. Line as in fx_link_read."""
        c = fxport.FxLinkClient(conn(connection), station, fmt=format, wait=wait, sum_check=sum_check, timeout=timeout)
        return c.write_bits(device, values) if bits else c.write_words(device, values)

    # ================================================================== Siemens 3964R / RK 512

    @tool
    def s3964r_send(connection: str, data: str, format: str = "hex", priority: str = "low", bcc: bool = True) -> dict:
        """Send one telegram with the Siemens 3964R procedure (STX / DLE handshake, DLE doubling, DLE ETX BCC).
        data: payload (hex by default, or ascii with format="ascii"). priority: our side's priority for STX
        conflicts, must differ from the partner's (default low). bcc=false gives plain 3964.
        Line: point to point RS-232/RS-422, settings as configured on the partner (often 9600 8E1).
        Telegrams the partner sends during an STX conflict are returned in received_during_conflict."""
        link = siemens3964r.S3964R(conn(connection), priority, bcc)
        return link.send(parse_data(data, format))

    @tool
    def s3964r_receive(connection: str, timeout: float = 5.0, bcc: bool = True) -> dict:
        """Wait up to `timeout` s for the partner to send a 3964R telegram, acknowledge it and return the data.
        Same line settings as the partner (often 9600 8E1)."""
        c = conn(connection)
        data = siemens3964r.S3964R(c, "low", bcc).receive(timeout)
        if data is None:
            return {"received": False, "note": f"nothing received in {timeout} s (line {line_settings(c)})"}
        return {"received": True, "hex": data.hex(" "), "ascii": data.decode("latin-1")}

    @tool
    def s3964r_rk512_fetch(connection: str, area: str = "DB", db: int = 1, offset: int = 0, count: int = 1, priority: str = "low", timeout: float = 5.0) -> dict:
        """Read data from an RK 512 partner (S7 CP 340/341/441, S5 CP 524/544) with a FETCH over 3964R.
        area: DB (db = DB number 0-255, offset and count in data words), or I / Q / M (offset and count in bytes).
        Returns words for DB, bytes for I/Q/M. Line: as set on the CP (often 9600 8E1); priorities must differ.
        Example: s3964r_rk512_fetch(conn, "DB", 10, 0, 8)."""
        link = siemens3964r.S3964R(conn(connection), priority)
        data = siemens3964r.RK512(link, timeout).fetch(area, db, offset, count)
        out: dict[str, Any] = {"area": area.upper(), "db": db, "offset": offset, "hex": data.hex(" ")}
        if area.upper() in ("DB", "D", "DX", "X"):
            out["words"] = [int.from_bytes(data[i : i + 2], "big") for i in range(0, len(data) - 1, 2)]
        else:
            out["bytes"] = list(data)
        return out

    @tool
    def s3964r_rk512_send(connection: str, area: str, db: int, offset: int, values: list[int], priority: str = "low", timeout: float = 5.0) -> dict:
        """Write data to an RK 512 partner with a SEND over 3964R. area DB: values are 16-bit words written from
        data word `offset` of DB `db`; area M / Q: values are bytes. Writing to a PLC changes what its program sees:
        confirm with the user what the DB holds first."""
        a = area.upper()
        words = a in ("DB", "D", "DX", "X")
        data = b"".join((v & 0xFFFF).to_bytes(2, "big") for v in values) if words else bytes(v & 0xFF for v in values)
        link = siemens3964r.S3964R(conn(connection), priority)
        return siemens3964r.RK512(link, timeout).send(area, db, offset, data)

    # ================================================================== Siemens PPI (read only)

    @tool
    def ppi_read(connection: str, area: str = "V", offset: int = 0, length: int = 2, plc: int = 2, local: int = 0, timeout: float = 1.0) -> dict:
        """Read memory from a Siemens S7-200 over PPI (read only). area: V (V memory), I, Q, M, SM, AI, AQ.
        offset: byte address (VB100 -> 100); length: bytes (1-200). Returns bytes plus big-endian words.
        Line: 9600 8E1 (also 19200 / 187500 if set in the PLC), RS-485 on the 9-pin port (pin 3 B/D+, pin 8 A/D-).
        plc: PLC station address (default 2); local: our address (default 0). Works as the only master on the bus.
        Example: ppi_read(conn, "V", 100, 4) reads VB100-VB103 (VW100, VW102)."""
        data = ppi.PPIClient(conn(connection), plc, local, timeout).read(area, offset, length)
        return {"area": area.upper(), "offset": offset, "hex": data.hex(" "), "bytes": list(data), "words_be": [int.from_bytes(data[i : i + 2], "big") for i in range(0, len(data) - 1, 2)]}

    @tool
    def ppi_scan(connection: str, first: int = 0, last: int = 31, local: int = 0, timeout: float = 0.15) -> dict:
        """Find stations on a PPI / PROFIBUS-FDL bus by sending an FDL status request to each address.
        Line: 9600 8E1 for S7-200 PPI. Returns the addresses that answered and their station type."""
        c = ppi.PPIClient(conn(connection), 2, local, timeout)
        found = []
        for a in range(first, last + 1):
            if a == local:
                continue
            r = c.probe(a, timeout)
            if r:
                found.append(r)
        return {"found": found, "line": line_settings(conn(connection))}

    # ================================================================== Danfoss FC protocol

    @tool
    def danfoss_read_parameter(connection: str, parameter: str, address: int = 1, index: int = 0, conversion_index: int | None = None, timeout: float = 0.5) -> dict:
        """Read a Danfoss VLT/FC drive parameter with the FC protocol (RS-485, drive 8-30 Protocol = FC).
        parameter: as printed in the manual, e.g. "16-13" (frequency) or "3-41"; index for array parameters.
        conversion_index: the parameter's conversion index from the manual (e.g. -2): value is then also scaled.
        The control word sent alongside has 'data valid' (bit 10) clear, so the drive ignores it.
        Line: default 9600 8E1, address 1 (8-31/8-32/8-33)."""
        r = danfoss_fc.DanfossFC(conn(connection), address, timeout).read_parameter(parameter, index)
        if conversion_index is not None:
            r["scaled"] = r["value_signed"] * 10**conversion_index
        return r

    @tool
    def danfoss_write_parameter(connection: str, parameter: str, value: int, address: int = 1, index: int = 0, eeprom: bool = False, dword: bool = False, timeout: float = 0.5) -> dict:
        """Write a Danfoss FC drive parameter (integer in the parameter's units: 100.0 Hz with conversion index -1 is 1000).
        eeprom=true stores it permanently; dword=true for 32-bit parameters. Changing motor data, limits or ramps changes
        how the motor runs: confirm with the user first. Many parameters can only be changed while the motor is stopped (error 17)."""
        return danfoss_fc.DanfossFC(conn(connection), address, timeout).write_parameter(parameter, value, index, eeprom, dword)

    @tool
    def danfoss_control(connection: str, command: str = "status", address: int = 1, reference_percent: float = 0.0, control_word: int | None = None, confirm: bool = False, timeout: float = 0.5) -> dict:
        """Send the control word and bus reference to a Danfoss FC drive and decode the status word (FC profile, 8-10).
        command: status (control word ignored, nothing changes), start (0x047C), stop (ramp stop 0x043C),
        coast (0x0434), reset (0x04BC, clears a trip), or raw (use control_word).
        reference_percent: -100..100 % of the reference range (0x4000 = 100 %). The drive obeys only when 8-50..8-56 /
        8-01/8-02 select the bus as control source. Anything except status can start or stop the motor:
        confirm with the user, then call with confirm=true."""
        cmds = {"start": danfoss_fc.CTW_START, "stop": danfoss_fc.CTW_STOP, "coast": danfoss_fc.CTW_COAST, "reset": danfoss_fc.CTW_RESET, "status": 0}
        cmd = command.lower()
        if cmd == "raw":
            if control_word is None:
                raise ToolFailure("command raw needs control_word")
            ctw = control_word
        elif cmd in cmds:
            ctw = cmds[cmd]
        else:
            raise ToolFailure(f"command must be one of {', '.join([*cmds, 'raw'])}")
        if cmd != "status":
            _need_confirm(confirm, f"Danfoss control command {cmd}")
        if not -200 <= reference_percent <= 200:
            raise ToolFailure("reference_percent out of range")
        ref = int(round(reference_percent * 0x4000 / 100)) & 0xFFFF
        r = danfoss_fc.DanfossFC(conn(connection), address, timeout).transact((ctw, ref))
        r["sent_control_word"] = f"0x{ctw:04X}"
        r["sent_reference"] = f"0x{ref:04X}"
        return r

    # ================================================================== J1708 / J1587

    @tool
    def j1708_listen(connection: str, seconds: float = 2.0) -> dict:
        """Listen to a J1708/J1587 heavy-truck data link and decode the messages (MID, PIDs with scaled values,
        fault codes from PID 194). Line: 9600 8N1. Listening is passive and safe.
        A plain RS-485 adapter can listen (A to J1708 +, B to J1708 -; 6/9-pin Deutsch diagnostic connector pins F/G or A/B, check the vehicle)."""
        c = conn(connection)
        c.flush_input()
        data = c.read(timeout=seconds, max_bytes=None)
        out = j1708.decode_stream(data)
        out["bytes"] = len(data)
        if not data:
            out["note"] = f"nothing received (line {line_settings(c)}; J1708 is 9600 8N1). Check ignition on, wiring polarity."
        elif not out["messages"]:
            out["note"] = "bytes received but no valid J1708 messages: check 9600 8N1 and polarity"
        return out

    @tool
    def j1708_decode(data: str, format: str = "hex") -> dict:
        """Decode J1708 bytes (one or more messages, hex) into J1587 parameters. Checks the two's-complement checksum."""
        return j1708.decode_stream(parse_data(data, format))

    @tool
    def j1708_request(connection: str, pid: int, mid: int = 172, listen_s: float = 1.0) -> dict:
        """Transmit a J1587 parameter request (PID 0) for `pid` from MID `mid` (172 = service tool), then decode
        what comes back. Transmitting needs a J1708-compatible transceiver; this tool does no bus arbitration
        or collision detection, so on a busy bus the request can collide. Ask the user before transmitting on a vehicle."""
        c = conn(connection)
        msg = j1708.request(pid, mid)
        c.flush_input()
        c.write(msg)
        data = c.read(timeout=listen_s)
        if data.startswith(msg):
            data = data[len(msg):]
        out = j1708.decode_stream(data)
        out["sent"] = msg.hex(" ")
        out["answers"] = [m for m in out["messages"] if any(p.get("pid") == pid for p in m["params"])]
        return out

    # ================================================================== Mitsubishi inverter protocol

    @tool
    def mitsu_inv_read(connection: str, code: str = "6F", station: int = 0, wait: int | None = 0, cr_lf: int = 1, timeout: float = 1.0) -> dict:
        """Read with the Mitsubishi inverter protocol (FR-E700/E800, FR-D700, FR-A800 ...): instruction code in hex.
        Common codes: 6F output frequency (0.01 Hz), 70 output current, 71 output voltage, 7A status monitor,
        7B operation mode, 6D set frequency (RAM). Parameters: codes 00-63 hex read Pr.0-99 (see the manual's
        instruction code list). station: Pr.117 (PU) / Pr.331 (RS-485 terminals). wait: waiting-time digit
        (x10 ms) or null when Pr.123 is not 9999. cr_lf: Pr.124 (0 none, 1 CR, 2 CR LF).
        Line: PU-port default 19200 8E2 (Pr.118-120)."""
        return mitsu_inverter.MitsuInverter(conn(connection), station, wait, cr_lf, timeout).read(code)

    @tool
    def mitsu_inv_write(connection: str, code: str, data: int, digits: int = 4, station: int = 0, wait: int | None = 0, cr_lf: int = 1, timeout: float = 1.0) -> dict:
        """Write with the Mitsubishi inverter protocol: instruction code (hex) and data (integer, sent as `digits` hex digits).
        Examples: ED = set frequency in RAM (0.01 Hz units), FB = operation mode (0 = NET). Writing parameters changes
        how the motor runs: confirm with the user first. Writes need NET operation mode (error A otherwise)."""
        return mitsu_inverter.MitsuInverter(conn(connection), station, wait, cr_lf, timeout).write(code, data, digits)

    @tool
    def mitsu_inv_status(connection: str, station: int = 0, wait: int | None = 0, cr_lf: int = 1, timeout: float = 1.0) -> dict:
        """Mitsubishi inverter status: status monitor bits (running, direction, up to frequency, overload, fault),
        operation mode, output frequency, current and voltage (units as on FR-E700/E800). Read only."""
        return mitsu_inverter.MitsuInverter(conn(connection), station, wait, cr_lf, timeout).status()

    @tool
    def mitsu_inv_run(connection: str, direction: str, station: int = 0, wait: int | None = 0, cr_lf: int = 1, confirm: bool = False, timeout: float = 1.0) -> dict:
        """Run command (instruction FA): direction forward, reverse or stop. Needs NET operation mode and the
        inverter configured to take its run command from communication (Pr.338). Starts the motor: confirm with
        the user, then call with confirm=true."""
        d = direction.lower()
        if d not in mitsu_inverter.RUN_BITS:
            raise ToolFailure("direction must be forward, reverse or stop")
        if d != "stop":
            _need_confirm(confirm, f"Running the motor {d}")
        return mitsu_inverter.MitsuInverter(conn(connection), station, wait, cr_lf, timeout).write("FA", mitsu_inverter.RUN_BITS[d], digits=2)

    @tool
    def mitsu_inv_set_frequency(connection: str, hz: float, station: int = 0, eeprom: bool = False, wait: int | None = 0, cr_lf: int = 1, timeout: float = 1.0) -> dict:
        """Set the running frequency (instruction ED in RAM, EE in RAM and EEPROM) in Hz (0.01 Hz resolution).
        If the motor is running it changes speed at once: confirm with the user first."""
        code = "EE" if eeprom else "ED"
        r = mitsu_inverter.MitsuInverter(conn(connection), station, wait, cr_lf, timeout).write(code, int(round(hz * 100)))
        r["hz"] = hz
        return r
