"""Troubleshooting routines: find ports and adapters, guess the baud rate, scan Modbus
lines and units, probe industrial network ports, test loopback wiring, find EtherNet/IP devices."""

from __future__ import annotations

import glob
import os
import socket
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Any

from .analysis import analyze_bytes
from .library import get_library
from .protocols import modbus
from .protocols.enip import list_identity_request, parse_list_identity

if TYPE_CHECKING:
    from .connection import Connection

COMMON_BAUDS = [9600, 19200, 38400, 57600, 115200, 4800, 2400, 1200, 230400, 460800, 921600, 300, 600, 14400, 28800, 76800, 250000, 500000, 1000000]


# --------------------------------------------------------------------------- ports


def list_ports() -> dict[str, Any]:
    """Serial ports with the adapter identified from its USB id, plus (Linux) CAN, I2C and SPI interfaces."""
    from serial.tools import list_ports as lp

    lib = get_library()
    ports = []
    for p in sorted(lp.comports(), key=lambda x: x.device):
        entry: dict[str, Any] = {
            "port": p.device,
            "description": p.description,
            "hwid": p.hwid,
            "manufacturer": p.manufacturer,
            "product": p.product,
            "serial_number": p.serial_number,
        }
        if p.vid is not None:
            entry["usb_id"] = f"{p.vid:04X}:{p.pid:04X}"
            matches = lib.adapters_for_usb(p.vid, p.pid)
            if matches:
                entry["chip"] = matches[0].get("chip")
                entry["possible_adapters"] = [{"id": a["id"], "name": a.get("name"), "provides": a.get("provides")} for a in matches]
        if sys.platform.startswith("linux") and p.device in ("/dev/ttyAMA0", "/dev/ttyS0", "/dev/serial0"):
            entry["adapter"] = {"id": "pi-uart", "name": "Raspberry Pi on-board UART (3.3 V TTL, GPIO14 TX / GPIO15 RX)"}
        ports.append({k: v for k, v in entry.items() if v not in (None, "", "n/a")})
    out: dict[str, Any] = {"serial": ports, "platform": sys.platform, "can": can_adapters(ports)}
    if sys.platform.startswith("linux"):
        out["i2c"] = sorted(glob.glob("/dev/i2c-*"))
        out["spi"] = sorted(glob.glob("/dev/spidev*"))
    else:
        out["can_note"] = "CAN adapters are not serial ports on Windows: open them with open_can (interface pcan, gs_usb, kvaser, vector, ixxat or slcan). Adapters found by their drivers are listed under can."
    return out


def can_adapters(serial_ports: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """CAN interfaces that can be opened here: SocketCAN on Linux; on Windows the adapters whose
    vendor drivers report them (PEAK, candleLight/gs_usb, Kvaser, Vector, IXXAT); and serial ports
    whose USB id belongs to a CAN adapter (slcan firmware)."""
    found: list[dict[str, Any]] = []
    if sys.platform.startswith("linux"):
        for path in glob.glob("/sys/class/net/*"):
            try:
                if open(os.path.join(path, "type")).read().strip() == "280":
                    name = os.path.basename(path)
                    state = open(os.path.join(path, "operstate")).read().strip()
                    found.append({"interface": "socketcan", "channel": name, "state": state, "label": f"{name} (SocketCAN)", "hint": None if state in ("up", "unknown") else f"sudo ip link set {name} up type can bitrate 500000"})
            except OSError:
                pass
    else:
        import logging

        logging.getLogger("can").setLevel(logging.CRITICAL)  # python-can logs a warning per missing vendor DLL
        names = {"pcan": "PEAK PCAN-USB", "gs_usb": "candleLight / CANable (gs_usb)", "kvaser": "Kvaser", "vector": "Vector", "ixxat": "IXXAT"}
        try:
            import can

            for cfg in can.detect_available_configs(list(names)):
                ch = cfg.get("channel")
                found.append({"interface": cfg["interface"], "channel": str(ch), "label": f"{names.get(cfg['interface'], cfg['interface'])} {ch}"})
        except Exception:  # missing drivers or libusb: nothing to report
            pass
    for p in serial_ports or []:
        if any("can" in (a.get("provides") or []) for a in p.get("possible_adapters", [])):
            found.append({"interface": "slcan", "channel": f"{p['port']}@115200", "label": f"{p['possible_adapters'][0]['name']} on {p['port']} (slcan)"})
    return found


# --------------------------------------------------------------------------- autobaud


def score_line(data: bytes) -> tuple[float, str]:
    if not data:
        return 0.0, "no data"
    a = analyze_bytes(data)
    best = 0.0
    why = "unrecognised"
    for d in a.get("detected", []):
        p = d["protocol"]
        if p == "Modbus RTU":
            s, w = 0.85 + 0.15 * d["coverage"], f"Modbus RTU frames ({d['frames']})"
        elif p in ("NMEA 0183", "Modbus ASCII", "Siemens USS"):
            s, w = 0.95, p
        else:
            s, w = 0.5 + 0.45 * a["printable_ratio"], p
        if s > best:
            best, why = s, w
    if best == 0.0:
        best = max(0.0, 0.4 * a["printable_ratio"] - 0.3 * a["high_bit_ratio"])
        why = f"printable {a['printable_ratio']:.0%}, high-bit {a['high_bit_ratio']:.0%}"
    return round(best, 3), why


def autobaud(conn: "Connection", bauds: list[int] | None = None, framings: list[str] | None = None, probe: bytes | None = None, listen_s: float = 1.0, stop_score: float = 0.9) -> dict[str, Any]:
    """Try line settings and score what comes back.

    Passive (probe=None) works for devices that talk on their own (GPS, scales, PLC debug ports,
    a running Modbus bus). With a probe (e.g. b"\\r", b"*IDN?\\n", a Modbus request) each setting
    is tested by sending it and scoring the reply. For Modbus devices prefer modbus_line_scan.
    """
    bauds = bauds or COMMON_BAUDS[:11]
    framings = framings or ["8N1"]
    original = conn.transport.describe()
    results = []
    best = None
    for fr in framings:
        for b in bauds:
            conn.transport.configure(baudrate=b, framing=fr)
            conn.flush_input()
            if probe:
                rx = conn.transact(probe, timeout=listen_s, idle=0.1, strip_echo=True)["rx"]
            else:
                time.sleep(listen_s)
                rx = conn.read(timeout=0.01)
            s, why = score_line(rx)
            r = {"baudrate": b, "framing": fr, "score": s, "bytes": len(rx), "why": why, "sample": rx[:24].hex(" ")}
            results.append(r)
            if best is None or s > best["score"]:
                best = r
            if s >= stop_score:
                break
        if best and best["score"] >= stop_score:
            break
    if best and best["score"] >= 0.5:
        conn.transport.configure(baudrate=best["baudrate"], framing=best["framing"])
        conn.note(f"autobaud chose {best['baudrate']} {best['framing']} ({best['why']})")
        applied = True
    else:
        conn.transport.configure(baudrate=original.get("baudrate"), framing=original.get("framing"))
        applied = False
    return {
        "best": best,
        "applied": applied,
        "tried": sorted(results, key=lambda r: -r["score"])[:10],
        "hint": None if applied else "Nothing convincing. If the device only answers when asked, give a probe or use modbus_line_scan. Check wiring and that the device is powered.",
    }


# --------------------------------------------------------------------------- Modbus


def modbus_scan_units(conn: "Connection", units: list[int] | None = None, mode: str = "rtu", address: int = 0, fc: int = 3, timeout: float = 0.2) -> dict[str, Any]:
    """Poll each unit id; a unit that answers, even with an exception, exists."""
    units = units or list(range(1, 248))
    client = modbus.ModbusClient(conn, mode=mode, timeout=timeout)
    found = []
    noise = 0
    for u in units:
        try:
            r = client.call(modbus.pdu_read(fc, address, 1), unit=u)
            found.append({"unit": u, "reply": r})
        except modbus.ModbusError as e:
            msg = str(e)
            if msg.startswith("exception"):
                found.append({"unit": u, "exception": msg})
            elif "bad CRC" in msg or "response from unit" in msg:
                noise += 1
    out: dict[str, Any] = {"line": conn.transport.describe(), "units_tried": len(units), "found": found}
    if noise:
        out["corrupt_replies"] = noise
        out["hint"] = "Some replies had bad CRCs or wrong unit ids: likely wrong parity/baud, missing termination, or two devices with the same address."
    return out


def modbus_line_scan(
    conn: "Connection",
    bauds: list[int] | None = None,
    framings: list[str] | None = None,
    units: list[int] | None = None,
    address: int = 0,
    fc: int = 3,
    timeout: float = 0.15,
    stop_on_first: bool = True,
) -> dict[str, Any]:
    """Find baud rate, parity and unit id of an unknown Modbus RTU device."""
    bauds = bauds or [9600, 19200, 38400, 115200, 57600, 4800, 2400]
    framings = framings or ["8E1", "8N1", "8N2", "8O1"]
    units = units or [1, 2, 3, 10, 100, 247]
    client = modbus.ModbusClient(conn, mode="rtu", timeout=timeout)
    hits = []
    tried = 0
    t0 = time.monotonic()
    for b in bauds:
        for fr in framings:
            conn.transport.configure(baudrate=b, framing=fr)
            for u in units:
                tried += 1
                try:
                    r = client.call(modbus.pdu_read(fc, address, 1), unit=u)
                    hits.append({"baudrate": b, "framing": fr, "unit": u, "reply": r})
                except modbus.ModbusError as e:
                    if str(e).startswith("exception"):
                        hits.append({"baudrate": b, "framing": fr, "unit": u, "exception": str(e)})
                    else:
                        continue
                if stop_on_first:
                    conn.note(f"modbus line scan found unit {u} at {b} {fr}")
                    return {"found": hits, "tried": tried, "seconds": round(time.monotonic() - t0, 1), "applied": {"baudrate": b, "framing": fr, "unit": u}}
    return {
        "found": hits,
        "tried": tried,
        "seconds": round(time.monotonic() - t0, 1),
        "hint": None if hits else "No answer at any setting. Check A/B polarity (swap them), ground, termination at the far end, that the device has Modbus RTU enabled (many drives default to another protocol), and widen the unit list.",
    }


# --------------------------------------------------------------------------- loopback / wiring


def loopback_test(conn: "Connection", count: int = 5, size: int = 64, timeout: float = 1.0) -> dict[str, Any]:
    """Send patterns and expect them back: run with a TX-RX jumper on RS-232/TTL, or on a 2-wire RS-485
    adapter that echoes. Bit errors point to baud tolerance or noise; nothing back points to the adapter."""
    patterns = [bytes([0x55] * size), bytes([0xAA] * size), bytes(range(size)), bytes([0x00, 0xFF] * (size // 2)), os.urandom(size)]
    results = []
    for i in range(count):
        p = patterns[i % len(patterns)]
        rx = conn.transact(p, timeout=timeout, complete=lambda b, n=len(p): len(b) >= n, strip_echo=False)["rx"]
        errors = sum(bin(a ^ b).count("1") for a, b in zip(p, rx)) + 8 * abs(len(p) - len(rx))
        results.append({"pattern": p[:8].hex(" ") + "...", "sent": len(p), "received": len(rx), "bit_errors": errors})
    ok = all(r["bit_errors"] == 0 for r in results)
    got_any = any(r["received"] for r in results)
    return {
        "ok": ok,
        "results": results,
        "verdict": "loopback clean" if ok else ("nothing came back: no jumper/echo, adapter not transmitting, or wrong port" if not got_any else "data came back with errors: check baud tolerance of the adapter, cable length, noise, flow control"),
    }


# --------------------------------------------------------------------------- network

INDUSTRIAL_PORTS = {
    22: "SSH",
    23: "Telnet (also many serial device servers' console)",
    80: "HTTP (device web page)",
    102: "Siemens S7comm (ISO-TSAP)",
    443: "HTTPS",
    502: "Modbus TCP",
    789: "Red Lion Crimson",
    1911: "Niagara Fox",
    1962: "Phoenix Contact PCWorx",
    2101: "Digi RealPort",
    2404: "IEC 60870-5-104",
    4000: "serial device server (raw)",
    4001: "Moxa NPort (raw TCP, port 1)",
    4840: "OPC UA",
    5007: "Mitsubishi MELSEC (SLMP)",
    5024: "SCPI telnet",
    5025: "SCPI raw socket",
    9600: "Omron FINS",
    10001: "Lantronix raw serial tunnel",
    18245: "GE SRTP",
    20000: "DNP3",
    20256: "Unitronics PCOM",
    44818: "EtherNet/IP explicit messaging (Allen-Bradley, Omron, ...)",
}


def _tcp_open(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def tcp_probe(host: str, ports: list[int] | None = None, timeout: float = 0.7, identify: bool = True) -> dict[str, Any]:
    """Which industrial services answer on `host`. With identify=True, asks Modbus TCP for its
    device id and EtherNet/IP for its identity."""
    ports = ports or sorted(INDUSTRIAL_PORTS)
    try:
        addr = socket.gethostbyname(host)
    except OSError as e:
        return {"host": host, "error": f"cannot resolve: {e}"}
    with ThreadPoolExecutor(max_workers=32) as ex:
        res = dict(zip(ports, ex.map(lambda p: _tcp_open(addr, p, timeout), ports)))
    open_ports = [{"port": p, "service": INDUSTRIAL_PORTS.get(p, "")} for p, ok in res.items() if ok]
    out: dict[str, Any] = {"host": host, "address": addr, "open": open_ports, "closed_count": len(ports) - len(open_ports)}
    if identify:
        if res.get(44818):
            try:
                out["ethernet_ip"] = enip_list_identity(addr)
            except OSError as e:
                out["ethernet_ip"] = {"error": str(e)}
        if res.get(502):
            out["modbus_tcp"] = _modbus_tcp_identify(addr)
    if not open_ports:
        out["hint"] = "Nothing open. Ping it; check this computer is on the same subnet (device IPs are often 192.168.1.x or 192.168.0.x out of the box); some devices answer only UDP (BACnet 47808, EtherNet/IP I/O 2222)."
    return out


def _modbus_tcp_identify(host: str) -> dict[str, Any]:
    from .connection import Connection
    from .transports.net import TcpTransport

    conn = Connection("probe", TcpTransport(host, 502))
    try:
        conn.start()
        c = modbus.ModbusClient(conn, mode="tcp", unit=1, timeout=1.0)
        out: dict[str, Any] = {}
        try:
            out["device_id"] = c.call(modbus.pdu_read_device_id())["objects"]
        except modbus.ModbusError as e:
            out["device_id"] = str(e)
        try:
            out["holding_0"] = c.read_registers(0, 1)
        except modbus.ModbusError as e:
            out["holding_0"] = str(e)
        return out
    except Exception as e:
        return {"error": str(e)}
    finally:
        try:
            conn.stop()
        except Exception:
            pass


# The ListIdentity encoder/parser lives in protocols.enip; these names are kept for callers.
_enip_list_identity_request = list_identity_request
_parse_list_identity = parse_list_identity


def enip_list_identity(host: str, timeout: float = 1.5) -> list[dict[str, Any]]:
    """EtherNet/IP ListIdentity over TCP 44818: product name, vendor, revision, serial."""
    with socket.create_connection((host, 44818), timeout=timeout) as s:
        s.sendall(_enip_list_identity_request())
        data = b""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
            if len(data) >= 24 and len(data) >= 24 + struct.unpack("<H", data[2:4])[0]:
                break
    return _parse_list_identity(data)


def enip_discover(broadcast: str = "255.255.255.255", timeout: float = 2.0) -> list[dict[str, Any]]:
    """Broadcast ListIdentity on UDP 44818: finds Allen-Bradley PLCs, drives (with Ethernet), I/O adapters on the subnet."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.settimeout(0.2)
    found: dict[str, dict[str, Any]] = {}
    try:
        s.sendto(_enip_list_identity_request(), (broadcast, 44818))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, addr = s.recvfrom(4096)
            except socket.timeout:
                continue
            try:
                for item in _parse_list_identity(data):
                    item["reply_from"] = addr[0]
                    found[addr[0]] = item
            except (ValueError, struct.error):
                pass
    finally:
        s.close()
    return list(found.values())
