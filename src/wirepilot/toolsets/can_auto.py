"""CAN higher layers and automotive/industrial diagnostics: ISO-TP, OBD-II, UDS, J1939,
NMEA 2000, DeviceNet, CANopen PDO/LSS extras, ELM327 adapters, and OPC UA (asyncua, optional).

CAN tools take `connection`: the id returned by open_can. OPC UA tools take a session id from
opcua_connect (or an opc.tcp:// URL for a one-shot anonymous call). ELM327 tools take a serial
connection from open_serial.
"""

from __future__ import annotations

from typing import Any

from ..protocols import canopen_extras, devicenet, elm327, isotp, j1939, nmea2000, obd2, opcua_client, recognize_can, uds
from ..util import parse_data


def _hex(data: str) -> bytes:
    return parse_data(data, "hex") if data else b""


def register(tool, conn, manager) -> None:  # noqa: C901 - one closure per tool by design
    from ..tools import ToolFailure

    # ================================================================== ISO-TP
    def _cfg(tx_id: int, rx_id: int | None, extended: bool | None, padding: int | None, fd: bool, timeout: float, ext_tx: int | None = None, ext_rx: int | None = None, block_size: int = 0, st_min: int = 0) -> isotp.IsoTpConfig:
        if rx_id is None:
            if extended or tx_id > 0x7FF:
                p = isotp.parse_normal_fixed(tx_id)
                if not p:
                    raise ToolFailure("rx_id is required for 29-bit ids that are not normal fixed addressing (0x18DA<target><source>)")
                rx_id = isotp.normal_fixed_id(p["source"], p["target"], priority=p["priority"])
            else:
                rx_id = tx_id + 8
        return isotp.IsoTpConfig(tx_id, rx_id, extended, ext_tx, ext_rx, padding, fd, block_size=block_size, st_min=st_min, timeout=timeout)

    @tool
    def isotp_request(
        connection: str,
        tx_id: int,
        data: str,
        rx_id: int | None = None,
        extended: bool | None = None,
        padding: int | None = 0xCC,
        fd: bool = False,
        timeout: float = 1.0,
        tx_address_extension: int | None = None,
        rx_address_extension: int | None = None,
        block_size: int = 0,
        st_min: int = 0,
    ) -> dict:
        """Send one ISO-TP (ISO 15765-2) message and return the reply message. Handles single,
        first/consecutive and flow-control frames both ways (block size, STmin, wait frames).
        tx_id: request CAN id (e.g. 0x7E0 = 2016); rx_id: reply id (default tx_id+8 for 11-bit,
        swapped target/source for 29-bit normal fixed 0x18DA<target><source>).
        data: hex payload, e.g. "22 F1 90" (UDS read VIN) or "09 02" (OBD VIN).
        padding: fill byte for short frames (0xCC default; 0x55/0xAA/0x00 also common; null = no padding:
        some ECUs ignore frames shorter than 8 bytes). fd: CAN FD frames up to 64 bytes.
        tx/rx_address_extension: extended addressing byte (first data byte of every frame).
        block_size/st_min: what we ask the sender to use in our flow control frames."""
        cfg = _cfg(tx_id, rx_id, extended, padding, fd, timeout, tx_address_extension, rx_address_extension, block_size, st_min)
        rsp = isotp.request(conn(connection), cfg, _hex(data))
        return {"tx_id": f"0x{cfg.tx_id:X}", "rx_id": f"0x{cfg.rx_id:X}", "reply": rsp.hex(" "), "length": len(rsp)}

    @tool
    def isotp_send(connection: str, tx_id: int, data: str, rx_id: int | None = None, extended: bool | None = None, padding: int | None = 0xCC, fd: bool = False, timeout: float = 1.0) -> dict:
        """Send one ISO-TP message without waiting for a reply message (flow control from rx_id is
        still honoured for multi-frame messages). See isotp_request for the arguments."""
        cfg = _cfg(tx_id, rx_id, extended, padding, fd, timeout)
        n = isotp.send(conn(connection), cfg, _hex(data))
        return {"frames_sent": n}

    @tool
    def isotp_receive(connection: str, rx_id: int, tx_id: int | None = None, extended: bool | None = None, padding: int | None = 0xCC, timeout: float = 2.0) -> dict:
        """Wait for one ISO-TP message on rx_id. tx_id is where our flow-control frames go
        (default rx_id-8 for 11-bit)."""
        if tx_id is None:
            p = isotp.parse_normal_fixed(rx_id) if rx_id > 0x7FF else None
            tx_id = isotp.normal_fixed_id(p["source"], p["target"]) if p else rx_id - 8
        cfg = isotp.IsoTpConfig(tx_id, rx_id, extended, padding=padding, timeout=timeout)
        msg = isotp.receive(conn(connection), cfg, timeout)
        return {"message": msg.hex(" "), "length": len(msg)}

    @tool
    def isotp_decode_frame(data: str, address_extension: bool = False) -> dict:
        """Explain one CAN frame's ISO-TP meaning (SF/FF/CF/FC, lengths, sequence number, flow status, STmin)."""
        return isotp.describe(_hex(data), address_extension)

    @tool
    def can_describe_frame(can_id: int, data: str = "", extended: bool | None = None) -> dict:
        """Guess which higher-layer protocol a CAN frame belongs to (OBD-II, UDS, ISO-TP, J1939,
        NMEA 2000, DeviceNet, CANopen) and decode it. 11-bit ids are ambiguous between CANopen and
        DeviceNet: look at `alternatives` and at the other ids on the bus."""
        ext = extended if extended is not None else can_id > 0x7FF
        return recognize_can.describe_frame(can_id, ext, _hex(data))

    # ================================================================== OBD-II
    def _ext(addressing: str) -> bool:
        a = addressing.lower().replace("-", "").replace("_", "")
        if a in ("11bit", "11", "std", "standard"):
            return False
        if a in ("29bit", "29", "ext", "extended"):
            return True
        raise ToolFailure("addressing must be 11bit or 29bit")

    @tool
    def obd_detect(connection: str, timeout: float = 0.5) -> dict:
        """Find OBD-II ECUs on CAN: sends service 01 PID 00 with 11-bit (0x7DF) and then 29-bit
        (0x18DB33F1) functional addressing and lists who answered. Open the bus at 500000 first
        (most cars 2008+), 250000 if nothing answers. Ignition must be on.
        OBD-II connector: pin 6 CAN_H, pin 14 CAN_L, pins 4/5 ground, pin 16 +12 V."""
        c = conn(connection)
        out: dict[str, Any] = {}
        for name, ext in (("11bit", False), ("29bit", True)):
            replies = obd2.query(c, b"\x01\x00", ext, None, window=timeout, timeout=timeout)
            out[name] = [{"ecu": r["ecu"], "reply": r["payload"].hex(" ")} for r in replies]
        if not out["11bit"] and not out["29bit"]:
            out["hint"] = "No answer. Try the other bitrate (open_can with 250000/500000), check ignition and wiring (OBD pin 6 CAN_H, 14 CAN_L). Pre-2008 cars may not use CAN (try an ELM327 with elm327_init)."
        else:
            out["use_addressing"] = "11bit" if out["11bit"] else "29bit"
        return out

    @tool
    def obd_supported_pids(connection: str, addressing: str = "11bit", ecu: int | None = None) -> dict:
        """List the service 01 PIDs each ECU supports (walks the PID 00/20/40... bitmaps), with names.
        addressing: 11bit (0x7DF) or 29bit (0x18DB33F1). ecu: None = functional (all ECUs), or
        0-7 for 0x7E0+n (11-bit) / an address byte like 0x10 (29-bit)."""
        res = obd2.supported_pids(conn(connection), _ext(addressing), ecu)
        return {"ecus": {e: [{"pid": f"0x{p:02X}", "name": obd2.PIDS.get(p, ("(not decoded here)",))[0]} for p in pids] for e, pids in res.items()}}

    @tool
    def obd_read(connection: str, pids: list[int] | None = None, addressing: str = "11bit", ecu: int | None = None) -> dict:
        """Read and decode service 01 live data. pids: list of PID numbers, e.g. [12, 13, 5]
        (0x0C rpm, 0x0D speed, 0x05 coolant). Default: monitor status (MIL, DTC count), load, coolant,
        fuel trims, rpm, speed, intake temp, MAF, throttle, run time, fuel level, module voltage.
        Values come with units; unsupported PIDs are reported under `unanswered`."""
        return obd2.read_pids(conn(connection), pids or obd2.COMMON_PIDS, _ext(addressing), ecu)

    @tool
    def obd_read_dtcs(connection: str, kind: str = "stored", addressing: str = "11bit", ecu: int | None = None) -> dict:
        """Read diagnostic trouble codes: kind stored (service 03, confirmed, MIL), pending (07, this
        or last drive cycle) or permanent (0A, cannot be cleared by a scan tool). Codes are decoded to
        P/C/B/U form such as P0301."""
        return obd2.read_dtcs(conn(connection), kind, _ext(addressing), ecu)

    @tool
    def obd_clear_dtcs(connection: str, confirm: bool = False, addressing: str = "11bit", ecu: int | None = None) -> dict:
        """CLEARS DATA: service 04 erases stored and pending DTCs, freeze frames, readiness monitor
        results and other emission diagnostic data, and turns the MIL off. Readiness monitors must
        then re-run over several drive cycles (the vehicle can fail an inspection until they do).
        Ask the user first; call with confirm=true only after they agree. Engine off, ignition on."""
        if not confirm:
            raise ToolFailure("obd_clear_dtcs erases DTCs, freeze frames and readiness data. Ask the user, then call again with confirm=true.")
        c = conn(connection)
        c.note("OBD service 04: clear DTCs (confirmed by user)")
        return {"result": obd2.clear_dtcs(c, _ext(addressing), ecu)}

    @tool
    def obd_vehicle_info(connection: str, addressing: str = "11bit", ecu: int | None = None) -> dict:
        """Service 09 vehicle information: VIN, calibration ids (CALID), calibration verification
        numbers (CVN) and ECU name, per ECU."""
        return obd2.vehicle_info(conn(connection), _ext(addressing), ecu)

    @tool
    def obd_decode(pid: int, data: str) -> dict:
        """Decode the data bytes of one service 01 PID offline (e.g. pid 12, data "1A F8" -> 1726 rpm)."""
        return obd2.decode_pid(pid, _hex(data))

    # ================================================================== UDS
    def _uds(connection: str, tx_id: int, rx_id: int | None, extended: bool | None, padding: int | None, timeout: float) -> uds.UdsClient:
        return uds.UdsClient(conn(connection), _cfg(tx_id, rx_id, extended, padding, False, 1.0), p2=timeout)

    @tool
    def uds_session(connection: str, session: int = 1, tx_id: int = 0x7E0, rx_id: int | None = None, extended: bool | None = None, padding: int | None = 0xCC, timeout: float = 1.0) -> dict:
        """UDS DiagnosticSessionControl (0x10). session: 1 default, 2 programming, 3 extended diagnostic.
        Returns the ECU's P2/P2* timings. tx_id default 0x7E0 (engine ECU on 11-bit OBD ids, reply 0x7E8);
        29-bit: tx_id=0x18DA10F1 (ECU 0x10, tester 0xF1). Non-default sessions time out after ~5 s
        without uds_tester_present. Avoid session 2 unless you intend to reprogram."""
        return _uds(connection, tx_id, rx_id, extended, padding, timeout).session(session)

    @tool
    def uds_read_did(connection: str, dids: list[int] | None = None, tx_id: int = 0x7E0, rx_id: int | None = None, extended: bool | None = None, padding: int | None = 0xCC, timeout: float = 1.0) -> dict:
        """UDS ReadDataByIdentifier (0x22), one request per DID. Default DIDs: F190 VIN, F18C serial
        number, F187 spare part number, F189 software version, F18A supplier, F191 hardware number,
        F195 supplier software version, F197 system name. Pass e.g. [61840] for 0xF190 only."""
        cl = _uds(connection, tx_id, rx_id, extended, padding, timeout)
        out: dict[str, Any] = {}
        for did in dids or uds.COMMON_DIDS:
            try:
                r = cl.read_did(did)
                out[r["did"]] = r
            except uds.NegativeResponse as e:
                out[f"0x{did:04X}"] = {"name": uds.DIDS.get(did, ("",))[0], "error": str(e)}
        return {"dids": out}

    @tool
    def uds_read_dtcs(connection: str, sub_function: int = 2, status_mask: int = 0xFF, tx_id: int = 0x7E0, rx_id: int | None = None, extended: bool | None = None, padding: int | None = 0xCC, timeout: float = 2.0) -> dict:
        """UDS ReadDTCInformation (0x19). sub_function 2 = DTCs matching status_mask (0xFF all,
        0x08 confirmed, 0x04 pending), 10 (0x0A) = all supported DTCs, 1 = count only.
        DTCs are shown as 3-byte hex plus J2012-style text (P0123-1A) with status bits named."""
        return _uds(connection, tx_id, rx_id, extended, padding, timeout).read_dtcs(sub_function, status_mask)

    @tool
    def uds_clear_dtcs(connection: str, confirm: bool = False, group: int = 0xFFFFFF, tx_id: int = 0x7E0, rx_id: int | None = None, extended: bool | None = None, padding: int | None = 0xCC, timeout: float = 2.0) -> dict:
        """CLEARS DATA: UDS ClearDiagnosticInformation (0x14) erases DTCs and their snapshot/extended
        data in the ECU (group 0xFFFFFF = all). Ask the user first; call with confirm=true only after
        they agree."""
        if not confirm:
            raise ToolFailure("uds_clear_dtcs erases fault memory. Ask the user, then call again with confirm=true.")
        conn(connection).note("UDS 0x14 clear DTCs (confirmed by user)")
        return _uds(connection, tx_id, rx_id, extended, padding, timeout).clear_dtcs(group)

    @tool
    def uds_ecu_reset(connection: str, reset_type: int = 1, confirm: bool = False, tx_id: int = 0x7E0, rx_id: int | None = None, extended: bool | None = None, padding: int | None = 0xCC, timeout: float = 2.0) -> dict:
        """DANGEROUS: UDS ECUReset (0x11) restarts the ECU (1 hard, 2 key off/on, 3 soft). On a running
        vehicle or machine this can stop the engine or drop outputs. Only with the vehicle stationary
        and the user's explicit agreement: call with confirm=true after asking."""
        if not confirm:
            raise ToolFailure("uds_ecu_reset restarts the ECU (engine may stop). Ask the user, then call again with confirm=true.")
        conn(connection).note(f"UDS 0x11 ECU reset type {reset_type} (confirmed by user)")
        return _uds(connection, tx_id, rx_id, extended, padding, timeout).ecu_reset(reset_type)

    @tool
    def uds_tester_present(connection: str, suppress_response: bool = False, tx_id: int = 0x7E0, rx_id: int | None = None, extended: bool | None = None, padding: int | None = 0xCC, timeout: float = 1.0) -> dict:
        """UDS TesterPresent (0x3E): keeps a non-default session alive (send every 2 s)."""
        return _uds(connection, tx_id, rx_id, extended, padding, timeout).tester_present(suppress_response)

    @tool
    def uds_security_access(connection: str, level: int, key: str = "", tx_id: int = 0x7E0, rx_id: int | None = None, extended: bool | None = None, padding: int | None = 0xCC, timeout: float = 1.0) -> dict:
        """UDS SecurityAccess (0x27), raw. Odd level (1, 3, ...) = request seed: returns the seed.
        Even level (2, 4, ...) = send key: pass key in hex. No key algorithms are included; the
        key must come from the user. Repeated wrong keys lock the ECU out for a delay (NRC 0x36/0x37)."""
        return _uds(connection, tx_id, rx_id, extended, padding, timeout).security_access(level, _hex(key) if key else None)

    @tool
    def uds_request(connection: str, data: str, tx_id: int = 0x7E0, rx_id: int | None = None, extended: bool | None = None, padding: int | None = 0xCC, timeout: float = 2.0) -> dict:
        """Send any raw UDS request (hex, e.g. "22 F1 90") and return the response. Response pending
        (NRC 0x78) is waited out; other negative responses are returned with the NRC name. CAUTION:
        services 0x2E (write DID), 0x2F (I/O control), 0x31 (routines), 0x34-0x37 (download), 0x11
        and 0x14 change the ECU: ask the user first."""
        cl = _uds(connection, tx_id, rx_id, extended, padding, timeout)
        rsp = cl.request(_hex(data), raise_nrc=False)
        out: dict[str, Any] = {"response": rsp.hex(" ")}
        if rsp and rsp[0] == 0x7F and len(rsp) >= 3:
            out["negative"] = {"service": f"0x{rsp[1]:02X}", "nrc": f"0x{rsp[2]:02X}", "name": uds.NRC.get(rsp[2], "unknown")}
        return out

    # ================================================================== J1939
    @tool
    def j1939_listen(connection: str, seconds: float = 5.0) -> dict:
        """Listen passively to a J1939 bus (open_can bitrate 250000; 500000 on some newer trucks) and
        summarise per source address: PGNs with counts/rates, decoded values (engine speed, vehicle
        speed, coolant temperature, battery voltage, ...), address claims (NAME) and DM1 lamps/DTCs.
        BAM transfers (DM1 with several DTCs, VIN, component id) are reassembled."""
        return j1939.listen(conn(connection), seconds)

    @tool
    def j1939_request(connection: str, pgn: int, destination: int = 255, source: int = 249, timeout: float = 1.25) -> dict:
        """Request a PGN (PGN 59904) and decode the answers. destination 255 = all nodes, 0 = engine #1.
        source: our address (249 = service tool #1). Long answers arrive by BAM or RTS/CTS transport
        (we answer CTS). Examples: 65260 VIN, 65259 component id, 65242 software id, 65253 engine hours,
        65226 DM1, 60928 address claims. A NACK means the node does not support the PGN."""
        r = j1939.request(conn(connection), pgn, destination, source, timeout)
        return {"pgn": pgn, "name": j1939.PGN_NAMES.get(pgn, ""), "responses": r, "count": len(r)}

    @tool
    def j1939_address_claims(connection: str, timeout: float = 1.25) -> dict:
        """Ask every J1939 node for its address claim (request PGN 60928 from the null address) and
        decode each NAME: manufacturer code, function (engine, transmission, brakes...), instance,
        industry group, arbitrary-address capability."""
        return {"nodes": j1939.address_claims(conn(connection), timeout=timeout)}

    @tool
    def j1939_read_dm1(connection: str, source: int | None = None, seconds: float = 2.0) -> dict:
        """Active diagnostic trouble codes (DM1): lamp status (MIL, red stop, amber warning, protect)
        and SPN/FMI/occurrence count per DTC. Listens for the periodic DM1 broadcasts (1 s) and their
        BAM transfers; source limits to one address (0 = engine)."""
        res = j1939.listen(conn(connection), seconds)
        out = {}
        for n in res["nodes"]:
            if (source is None or n["source"] == source) and "dm1" in n:
                out[str(n["source"])] = n["dm1"]
        return {"dm1": out, "hint": "" if out else "No DM1 seen; try j1939_request pgn=65226 destination=<address>"}

    @tool
    def j1939_decode(can_id: int, data: str = "") -> dict:
        """Decode one J1939 frame offline: priority, PGN, source/destination, and SPN values for
        PGNs in the table (EEC1, EEC2, ETC2, CCVS, ET1, EFL/P1, HOURS, LFE, VEP1, AMB, IC1, DD, VD, LFC),
        DM1, address claim, request and acknowledgement."""
        info = j1939.parse_id(can_id)
        d = _hex(data)
        out: dict[str, Any] = {"id": info}
        if d:
            out["message"] = j1939.decode_message(info["pgn"], d)
        return out

    # ================================================================== NMEA 2000
    @tool
    def n2k_listen(connection: str, seconds: float = 5.0) -> dict:
        """Listen to an NMEA 2000 network (open_can bitrate 250000) and list devices by source
        address with their PGNs and latest decoded values: heading, attitude, speed, depth, position,
        COG/SOG, wind, engine rapid/dynamic, battery, temperature; fast-packet messages reassembled;
        address claims (manufacturer) and product information when broadcast."""
        return nmea2000.listen(conn(connection), seconds)

    @tool
    def n2k_request(connection: str, pgn: int, destination: int = 255, timeout: float = 1.5) -> dict:
        """ISO request for a PGN on NMEA 2000 (sent from the null address 254). Useful:
        60928 address claims (who is on the bus), 126996 product information (model, software, serial),
        126464 PGN list."""
        return {"responses": nmea2000.request(conn(connection), pgn, destination, timeout=timeout)}

    @tool
    def n2k_decode(pgn: int, data: str) -> dict:
        """Decode one complete NMEA 2000 payload offline (already reassembled for fast-packet PGNs)."""
        return nmea2000.decode(pgn, _hex(data))

    # ================================================================== DeviceNet
    @tool
    def devicenet_decode_id(can_id: int, data: str = "") -> dict:
        """Explain a DeviceNet 11-bit identifier (message group 1-4, MAC id, message id) and, for
        duplicate MAC checks and explicit messages, the frame body."""
        return devicenet.describe_frame(can_id, _hex(data))

    @tool
    def devicenet_scan(connection: str, first: int = 0, last: int = 63, master_mac: int = 0, timeout: float = 0.2, identity: bool = True) -> dict:
        """Find DeviceNet nodes (open_can at 125000, 250000 or 500000): for each MAC id, allocate the
        explicit connection (Group 2 only unconnected request, service 0x4B), read the Identity
        object (vendor, device type, product code, revision, serial, product name) and release.
        master_mac: our MAC id (must not be used by a node; 0 or 62 are common for tools).
        Each absent MAC costs `timeout` seconds (a full 0-63 scan at 0.2 s takes about 13 s).
        Do not run while a PLC scanner owns the nodes: they answer with 'object state conflict'."""
        return {"nodes": devicenet.scan(conn(connection), range(first, last + 1), master_mac, timeout, identity)}

    @tool
    def devicenet_identity(connection: str, mac: int, master_mac: int = 0, timeout: float = 0.5) -> dict:
        """Read the Identity object (class 1 instance 1) of one DeviceNet node."""
        m = devicenet.DeviceNetMaster(conn(connection), mac, master_mac, timeout)
        try:
            return {"mac": mac, **m.allocate(), **m.identity()}
        finally:
            if m.allocated:
                try:
                    m.release()
                except devicenet.DeviceNetError:
                    pass

    @tool
    def devicenet_get_attribute(connection: str, mac: int, class_id: int, instance: int, attribute: int, master_mac: int = 0, timeout: float = 0.5) -> dict:
        """Get_Attribute_Single (service 0x0E) over the explicit connection; long replies are
        reassembled from fragments. Returns the raw bytes (little-endian CIP data).
        Example: class 1 instance 1 attribute 7 = product name; class 0x0F = parameter objects on drives."""
        m = devicenet.DeviceNetMaster(conn(connection), mac, master_mac, timeout)
        try:
            raw = m.get_attribute(class_id, instance, attribute)
        finally:
            if m.allocated:
                try:
                    m.release()
                except devicenet.DeviceNetError:
                    pass
        out: dict[str, Any] = {"raw": raw.hex(" "), "length": len(raw)}
        if len(raw) in (1, 2, 4):
            out["uint_le"] = int.from_bytes(raw, "little")
        return out

    @tool
    def devicenet_set_attribute(connection: str, mac: int, class_id: int, instance: int, attribute: int, value: str, master_mac: int = 0, timeout: float = 0.5) -> dict:
        """CHANGES THE DEVICE: Set_Attribute_Single (service 0x10). value: hex bytes, little-endian
        (e.g. "E8 03" for UINT 1000). Writing drive parameters or I/O can move machinery: confirm the
        object, value and machine state with the user before calling."""
        c = conn(connection)
        c.note(f"DeviceNet set attribute MAC {mac} class 0x{class_id:X} inst {instance} attr {attribute} = {value}")
        m = devicenet.DeviceNetMaster(c, mac, master_mac, timeout)
        try:
            raw = m.set_attribute(class_id, instance, attribute, _hex(value))
        finally:
            if m.allocated:
                try:
                    m.release()
                except devicenet.DeviceNetError:
                    pass
        return {"ok": True, "reply": raw.hex(" ")}

    @tool
    def devicenet_check_mac(connection: str, mac: int, timeout: float = 1.0) -> dict:
        """Is a MAC id in use? Sends a Duplicate MAC ID check request for it; the node owning that MAC
        answers with its vendor id and serial number. Use before choosing master_mac."""
        return devicenet.check_mac(conn(connection), mac, timeout=timeout)

    # ================================================================== CANopen extras
    @tool
    def canopen_pdo_map(connection: str, node: int, kind: str = "tpdo", pdos: list[int] | None = None, eds_path: str | None = None, listen_s: float = 0.0) -> dict:
        """Describe what each PDO of a CANopen node carries: COB-ID, valid flag, transmission type,
        inhibit/event timers, and the mapped objects (index, subindex, bit length, byte offset), read
        by SDO from 0x1800/0x1A00 (tpdo) or 0x1400/0x1600 (rpdo). eds_path: EDS file to name the
        objects. listen_s > 0 (tpdo): also capture one frame of each TPDO and split it into values
        (needs the node operational: canopen_nmt start)."""
        return canopen_extras.pdo_map(conn(connection), node, kind, pdos, eds_path, listen_s)

    @tool
    def canopen_pdo_eds(eds_path: str, index: int | None = None, mappable_only: bool = False, limit: int = 300) -> dict:
        """Read an EDS/DCF file (CiA 306): device info and objects (name, data type, access,
        default, PDO mappable). index: only that object and its subindexes."""
        eds = canopen_extras.parse_eds(eds_path)
        objs = eds["objects"]
        if index is not None:
            pre = f"0x{index:04X}"
            objs = {k: v for k, v in objs.items() if k.startswith(pre)}
        if mappable_only:
            objs = {k: v for k, v in objs.items() if str(v.get("pdo_mappable", "0")).strip() in ("1", "true", "TRUE")}
        keys = list(objs)[:limit]
        return {"device": eds["device"], "objects": {k: objs[k] for k in keys}, "count": len(objs), "truncated": len(objs) > limit}

    @tool
    def canopen_lss_fastscan(connection: str, timeout: float = 0.05) -> dict:
        """LSS fastscan (CiA 305): find the identity (vendor, product, revision, serial) of one
        LSS slave without a configured node id. ~130 exchanges. The found slave is left in LSS
        configuration state, ready for canopen_lss_set_node_id; call canopen_lss_set_node_id or
        power-cycle to leave it. Only unconfigured slaves (node id 0xFF) take part."""
        r = canopen_extras.fastscan(conn(connection), timeout)
        if r is None:
            return {"found": False, "hint": "No unconfigured LSS slave answered (all have node ids, or the device does not support LSS)."}
        r.pop("raw", None)
        return {"found": True, **r, "state": "slave is in LSS configuration state"}

    @tool
    def canopen_lss_identify(connection: str, vendor_id: int, product_code: int, revision_low: int = 0, revision_high: int = 0xFFFFFFFF, serial_low: int = 0, serial_high: int = 0xFFFFFFFF) -> dict:
        """LSS identify remote slave: is any slave with this vendor/product and revision/serial in
        the given ranges on the bus? Also reports whether any non-configured slave exists."""
        c = conn(connection)
        return {"match": canopen_extras.identify_remote(c, vendor_id, product_code, revision_low, revision_high, serial_low, serial_high), "non_configured_present": canopen_extras.identify_non_configured(c)}

    @tool
    def canopen_lss_inquire(connection: str, vendor_id: int | None = None, product_code: int | None = None, revision: int | None = None, serial: int | None = None) -> dict:
        """Read vendor id, product code, revision, serial number and node id over LSS. With all four
        identity values given, that slave is selected (switch state selective); otherwise ALL LSS
        slaves are switched to configuration state, which only gives a clean answer when exactly one
        LSS device is on the bus. Slaves are returned to waiting state afterwards."""
        c = conn(connection)
        ident = (vendor_id, product_code, revision, serial)
        if all(v is not None for v in ident):
            if not canopen_extras.switch_selective(c, *ident):  # type: ignore[arg-type]
                raise ToolFailure("no LSS slave answered switch-state-selective with that identity")
        else:
            canopen_extras.switch_global(c, True)
        try:
            return canopen_extras.inquire(c)
        finally:
            canopen_extras.switch_global(c, False)

    @tool
    def canopen_lss_set_node_id(connection: str, node_id: int, vendor_id: int, product_code: int, revision: int, serial: int, store: bool = True, confirm: bool = False) -> dict:
        """CHANGES DEVICE CONFIGURATION: give the LSS slave with this identity a new node id (1-127;
        255 = unconfigured) and, with store=true, save it in the device. The new id takes effect after
        an NMT reset-communication or power cycle. Two nodes with the same id break the bus: check
        canopen_scan first. Ask the user, then call with confirm=true."""
        if not confirm:
            raise ToolFailure("canopen_lss_set_node_id changes the device's node id. Ask the user, then call again with confirm=true.")
        if not (1 <= node_id <= 127 or node_id == 255):
            raise ToolFailure("node_id must be 1-127 (or 255 for unconfigured)")
        c = conn(connection)
        c.note(f"LSS set node id {node_id} (confirmed by user)")
        if not canopen_extras.switch_selective(c, vendor_id, product_code, revision, serial):
            raise ToolFailure("no LSS slave answered switch-state-selective with that identity (check the numbers with canopen_lss_fastscan)")
        try:
            out: dict[str, Any] = {"configure_node_id": canopen_extras.configure_node_id(c, node_id)}
            if store:
                out["store"] = canopen_extras.store_configuration(c)
        finally:
            canopen_extras.switch_global(c, False)
        out["next"] = "send canopen_nmt reset-communication (or power cycle) for the new id to take effect"
        return out

    # ================================================================== ELM327
    elm_proto: dict[str, str] = {}

    def _elm_protocol(cid: str) -> str:
        c = conn(cid)
        p = elm_proto.get(cid)
        if p is None or p == "0":
            for cmd in ("ATE0", "ATS1", "ATH1"):
                elm327.command(c, cmd, 3.0)
            p = elm327.describe_protocol(c)["code"]
            elm_proto[cid] = p
        return p

    @tool
    def elm327_init(connection: str, protocol: str = "0") -> dict:
        """Reset and set up an ELM327 OBD adapter on a serial connection (open_serial at 38400; some
        adapters 115200 or 9600; Bluetooth SPP ports ignore the baud rate): ATZ, echo off, spaces on,
        headers on, ATSP<protocol>. protocol 0 = automatic; 6 = CAN 11-bit 500k, 7 = CAN 29-bit 500k,
        8 = CAN 11-bit 250k, 9 = CAN 29-bit 250k, 3 = ISO 9141-2, 4/5 = KWP2000, 1/2 = J1850.
        Then the first elm327_obd request makes it search for the protocol (may take ~5 s)."""
        c = conn(connection)
        out = elm327.init(c, protocol)
        elm_proto[connection] = protocol.upper()
        return out

    @tool
    def elm327_command(connection: str, command: str, timeout: float = 5.0) -> dict:
        """Send any ELM327 command (AT command such as ATRV, ATDPN, ATI, AT@1, or an OBD request in hex)
        and return the reply lines."""
        return {"lines": elm327.command(conn(connection), command, timeout)}

    @tool
    def elm327_obd(connection: str, request: str = "0100", timeout: float = 10.0) -> dict:
        """Send an OBD-II request through an ELM327 and decode the answers per ECU. request: hex
        service+PID, e.g. "0100" supported PIDs, "010C" rpm, "010D" speed, "0105" coolant,
        "03" stored DTCs, "07" pending, "0A" permanent, "0902" VIN. Mode 04 (clear) is refused here:
        use elm327_command "04" only after the user agrees (it erases DTCs and readiness data)."""
        if request.replace(" ", "").startswith("04"):
            raise ToolFailure("mode 04 clears DTCs and readiness data; ask the user, then send it with elm327_command")
        p = _elm_protocol(connection)
        res = elm327.obd_request(conn(connection), request, p, timeout)
        if p == "0":
            elm_proto.pop(connection, None)
        return res

    @tool
    def elm327_read_dtcs(connection: str) -> dict:
        """Stored (03), pending (07) and permanent (0A) DTCs through an ELM327, decoded to P/C/B/U codes."""
        p = _elm_protocol(connection)
        out = {}
        for name, req in (("stored", "03"), ("pending", "07"), ("permanent", "0A")):
            try:
                out[name] = elm327.obd_request(conn(connection), req, p)
            except elm327.Elm327Error as e:
                out[name] = {"error": str(e)}
        return out

    # ================================================================== OPC UA
    sessions: dict[str, opcua_client.Session] = {}

    def _session(session: str) -> tuple[opcua_client.Session, bool]:
        if session.startswith("opc.tcp://"):
            return opcua_client.connect(session), True
        s = sessions.get(session)
        if s is None:
            raise ToolFailure(f"no OPC UA session {session!r} (open: {', '.join(sessions) or 'none'}); call opcua_connect first or pass an opc.tcp:// URL")
        return s, False

    def _with_session(session: str, fn):
        s, temp = _session(session)
        try:
            return fn(s)
        finally:
            if temp:
                opcua_client.disconnect(s)

    @tool
    def opcua_endpoints(url: str, timeout: float = 5.0) -> dict:
        """GetEndpoints of an OPC UA server (url like opc.tcp://192.168.0.10:4840): each endpoint's
        security mode/policy and accepted user token types (Anonymous, UserName, Certificate). Use it
        to choose how to connect. Needs the asyncua library."""
        return {"url": url, "endpoints": opcua_client.endpoints(url, timeout)}

    @tool
    def opcua_connect(url: str, username: str | None = None, password: str | None = None, security: str | None = None, timeout: float = 5.0) -> dict:
        """Open an OPC UA session; returns a session id for the other opcua_ tools. Anonymous unless
        username/password are given. security: None (default, SecurityPolicy None) or an asyncua
        security string "Basic256Sha256,SignAndEncrypt,<client_cert.der>,<client_key.pem>[,<server_cert.der>]"
        (the server must trust the client certificate). Typical servers: Kepware (port 49320),
        Ignition (62541), Siemens S7-1500 built-in server (4840, enable it in TIA Portal).
        Close with opcua_disconnect."""
        s = opcua_client.connect(url, username, password, security, timeout)
        sessions[s.id] = s
        return {"session": s.id, "url": url, "user": username or "anonymous", **opcua_client.server_info(s)}

    @tool
    def opcua_disconnect(session: str) -> dict:
        """Close an OPC UA session opened by opcua_connect."""
        s = sessions.pop(session, None)
        if s is None:
            raise ToolFailure(f"no OPC UA session {session!r}")
        opcua_client.disconnect(s)
        return {"closed": session}

    @tool
    def opcua_sessions() -> dict:
        """List open OPC UA sessions."""
        return {"sessions": [{"session": s.id, "url": s.url, "user": s.user or "anonymous"} for s in sessions.values()]}

    @tool
    def opcua_browse(session: str, node_id: str = "i=85", max_children: int = 200, with_values: bool = True) -> dict:
        """List the children of a node: node id, browse name, display name, node class, and current
        value for variables. Start at i=85 (Objects folder); vendor tags are usually under
        ns=2;s=... (Kepware: ns=2;s=Channel1.Device1.Tag1; S7-1500: ns=3;s="DB".tag).
        session: id from opcua_connect, or an opc.tcp:// URL for a one-shot anonymous browse."""
        return _with_session(session, lambda s: opcua_client.browse(s, node_id, max_children, with_values))

    @tool
    def opcua_read(session: str, node_id: str, attributes: list[str] | None = None) -> dict:
        """Read a node: value (with type, status, timestamps), data type and display name by default.
        attributes: any of Value, DataType, BrowseName, DisplayName, NodeClass, Description,
        AccessLevel, UserAccessLevel. node_id examples: i=2258 (server time), ns=2;s=Machine.Speed."""
        return _with_session(session, lambda s: opcua_client.read(s, node_id, attributes))

    @tool
    def opcua_write(session: str, node_id: str, value: Any, data_type: str | None = None) -> dict:
        """CHANGES THE PROCESS: write a variable's value. The value is converted to the variable's
        data type (read from the server) unless data_type is given (Boolean, SByte, Byte, Int16,
        UInt16, Int32, UInt32, Int64, UInt64, Float, Double, String). Writing setpoints or commands
        can start or stop equipment: confirm the node and value with the user first. Returns the
        value before and after."""
        return _with_session(session, lambda s: opcua_client.write(s, node_id, value, data_type))
