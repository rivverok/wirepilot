"""KNXnet/IP discovery (optional): SEARCH_REQUEST to the KNX multicast group and
DESCRIPTION_REQUEST to one interface/router (UDP 3671).

Header: 06 10 service(2) total_length(2). HPAI: 08 01 ip(4) port(2) (UDP).
Services: 0201 SEARCH_REQUEST, 0202 SEARCH_RESPONSE, 0203 DESCRIPTION_REQUEST,
0204 DESCRIPTION_RESPONSE. Responses carry DIBs: 01 device info (54 bytes: medium,
status, individual address, project id, serial, multicast address, MAC, 30-byte name),
02 supported service families (family, version pairs).
Only discovery and description; tunnelling and group telegrams are not implemented.
"""

from __future__ import annotations

import socket
import struct
import time
from typing import Any

from . import ProtocolError

PORT = 3671
MULTICAST = "224.0.23.12"

SERVICES = {0x0201: "SEARCH_REQUEST", 0x0202: "SEARCH_RESPONSE", 0x0203: "DESCRIPTION_REQUEST", 0x0204: "DESCRIPTION_RESPONSE", 0x0205: "CONNECT_REQUEST", 0x0206: "CONNECT_RESPONSE", 0x0420: "TUNNELLING_REQUEST", 0x0530: "ROUTING_INDICATION"}
MEDIUM = {0x01: "reserved", 0x02: "TP1", 0x04: "PL110", 0x10: "RF", 0x20: "KNX IP"}
FAMILIES = {0x02: "core", 0x03: "device management", 0x04: "tunnelling", 0x05: "routing", 0x06: "remote logging", 0x07: "remote configuration", 0x08: "object server", 0x09: "security"}


class KnxError(ProtocolError):
    pass


def hpai(ip: str = "0.0.0.0", port: int = 0) -> bytes:
    return bytes([8, 1]) + socket.inet_aton(ip) + struct.pack(">H", port)


def frame(service: int, body: bytes) -> bytes:
    return bytes([6, 0x10]) + struct.pack(">HH", service, 6 + len(body)) + body


def search_request(ip: str, port: int) -> bytes:
    return frame(0x0201, hpai(ip, port))


def description_request(ip: str, port: int) -> bytes:
    return frame(0x0203, hpai(ip, port))


def individual_address(a: int) -> str:
    return f"{a >> 12}.{(a >> 8) & 0x0F}.{a & 0xFF}"


def parse_dibs(b: bytes) -> dict[str, Any]:
    out: dict[str, Any] = {}
    i = 0
    while i + 2 <= len(b):
        ln, typ = b[i], b[i + 1]
        if ln < 2 or i + ln > len(b):
            break
        d = b[i + 2 : i + ln]
        if typ == 0x01 and len(d) >= 52:
            out["medium"] = MEDIUM.get(d[0], f"0x{d[0]:02X}")
            out["programming_mode"] = bool(d[1] & 1)
            out["individual_address"] = individual_address(struct.unpack(">H", d[2:4])[0])
            out["project_installation_id"] = struct.unpack(">H", d[4:6])[0]
            out["serial"] = d[6:12].hex()
            out["multicast_address"] = socket.inet_ntoa(d[12:16])
            out["mac"] = d[16:22].hex(":")
            out["name"] = d[22:52].split(b"\x00", 1)[0].decode("latin-1")
        elif typ == 0x02:
            out["service_families"] = [{"family": FAMILIES.get(d[k], f"0x{d[k]:02X}"), "version": d[k + 1]} for k in range(0, len(d) - 1, 2)]
        else:
            out.setdefault("other_dibs", []).append({"type": typ, "data": d.hex(" ")})
        i += ln
    return out


def parse(data: bytes) -> dict[str, Any]:
    if len(data) < 6 or data[0] != 6 or data[1] != 0x10:
        raise KnxError(f"not a KNXnet/IP frame: {data[:6].hex(' ')}")
    service, total = struct.unpack(">HH", data[2:6])
    out: dict[str, Any] = {"service": SERVICES.get(service, f"0x{service:04X}")}
    body = data[6:total]
    if service == 0x0202 and len(body) >= 8:
        out["control_endpoint"] = f"{socket.inet_ntoa(body[2:6])}:{struct.unpack('>H', body[6:8])[0]}"
        out.update(parse_dibs(body[8:]))
    elif service == 0x0204:
        out.update(parse_dibs(body))
    else:
        out["data"] = body.hex(" ")
    return out


def _local_ip_for(target: str) -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((target, PORT))  # no packet is sent; picks the outgoing interface
        return s.getsockname()[0]
    except OSError:
        return "0.0.0.0"
    finally:
        s.close()


def _exchange(target: str, port: int, build: Any, want: int, timeout: float, local_ip: str | None, bind_ip: str) -> list[dict[str, Any]]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        if target.startswith("224."):
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        s.bind((bind_ip, 0))
        s.settimeout(0.1)
        ip = local_ip or (bind_ip if bind_ip else _local_ip_for(target))
        s.sendto(build(ip, s.getsockname()[1]), (target, port))
        found = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, addr = s.recvfrom(1024)
            except (socket.timeout, ConnectionResetError):
                continue
            try:
                p = parse(data)
            except (KnxError, struct.error, IndexError):
                continue
            if p["service"] == SERVICES[want]:
                p["reply_from"] = f"{addr[0]}:{addr[1]}"
                found.append(p)
                if not target.startswith("224."):
                    break
        return found
    finally:
        s.close()


def search(target: str = MULTICAST, port: int = PORT, timeout: float = 3.0, local_ip: str | None = None, bind_ip: str = "") -> list[dict[str, Any]]:
    """SEARCH_REQUEST; every KNX IP interface/router on the segment answers."""
    return _exchange(target, port, search_request, 0x0202, timeout, local_ip, bind_ip)


def describe(host: str, port: int = PORT, timeout: float = 2.0, local_ip: str | None = None, bind_ip: str = "") -> dict[str, Any]:
    r = _exchange(host, port, description_request, 0x0204, timeout, local_ip, bind_ip)
    if not r:
        raise KnxError(f"no DESCRIPTION_RESPONSE from {host}:{port}: check the IP, that it is a KNX IP interface/router, and firewall rules for UDP 3671")
    return r[0]
