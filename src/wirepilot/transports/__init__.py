"""Transport factory."""

from __future__ import annotations

from typing import Any

from .base import Frame, Transport, TransportError

KINDS = {
    "serial": "port (COM3, /dev/ttyUSB0, loop://, socket://host:port, rfc2217://host:port), baudrate, framing (8N1), rtscts, xonxoff, rs485_rts_control",
    "tcp": "host, port",
    "udp": "host, port, local_port",
    "can": "interface (socketcan, pcan, gs_usb, slcan, kvaser, virtual), channel, bitrate, fd",
    "sim": "device (echo, modbus, scpi), baudrate, parity; modbus sim listens at device_baudrate/device_parity (19200 8E1), unit 1",
}


def make_transport(kind: str, **params: Any) -> Transport:
    params = {k: v for k, v in params.items() if v is not None}
    if kind == "serial":
        from .serial_port import SerialTransport

        return SerialTransport(**params)
    if kind == "tcp":
        from .net import TcpTransport

        return TcpTransport(**params)
    if kind == "udp":
        from .net import UdpTransport

        return UdpTransport(**params)
    if kind == "can":
        from .can_bus import CanTransport

        return CanTransport(**params)
    if kind == "sim":
        from .sim import SimTransport

        return SimTransport(**params)
    raise TransportError(f"unknown transport kind {kind!r}; known: {', '.join(KINDS)}")


__all__ = ["Frame", "Transport", "TransportError", "make_transport", "KINDS"]
