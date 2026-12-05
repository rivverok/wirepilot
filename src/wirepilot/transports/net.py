"""TCP and UDP transports (Modbus TCP, raw socket servers, serial device servers, instrument LAN ports)."""

from __future__ import annotations

import select
import socket
from typing import Any

from .base import Frame, Transport, TransportError


class TcpTransport(Transport):
    kind = "tcp"

    def __init__(self, host: str, port: int, connect_timeout: float = 3.0):
        self.host = host
        self.port = int(port)
        self.connect_timeout = connect_timeout
        self._sock: socket.socket | None = None

    def open(self) -> None:
        try:
            self._sock = socket.create_connection((self.host, self.port), timeout=self.connect_timeout)
        except OSError as e:
            raise TransportError(f"cannot connect to {self.host}:{self.port}: {e}") from e
        self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._sock.setblocking(False)

    def close(self) -> None:
        if self._sock:
            try:
                self._sock.close()
            finally:
                self._sock = None

    @property
    def is_open(self) -> bool:
        return self._sock is not None

    def write(self, data: bytes, **meta: Any) -> None:
        if not self._sock:
            raise TransportError("socket is not open")
        self._sock.setblocking(True)
        try:
            self._sock.sendall(data)
        except OSError as e:
            raise TransportError(f"send failed: {e}") from e
        finally:
            if self._sock:
                self._sock.setblocking(False)

    def read(self, timeout: float) -> list[Frame]:
        if not self._sock:
            raise TransportError("socket is not open")
        r, _, _ = select.select([self._sock], [], [], timeout)
        if not r:
            return []
        try:
            data = self._sock.recv(65536)
        except BlockingIOError:
            return []
        except OSError as e:
            raise TransportError(f"receive failed: {e}") from e
        if not data:
            self.close()
            raise TransportError("remote end closed the connection")
        return [Frame(data)]

    def describe(self) -> dict[str, Any]:
        return {"kind": self.kind, "host": self.host, "port": self.port}


class UdpTransport(Transport):
    kind = "udp"
    framed = True

    def __init__(self, host: str, port: int, local_port: int = 0, local_host: str = ""):
        self.host = host
        self.port = int(port)
        self.local_port = int(local_port)
        self.local_host = local_host
        self._sock: socket.socket | None = None

    def open(self) -> None:
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.bind((self.local_host, self.local_port))
            self._sock.setblocking(False)
        except OSError as e:
            raise TransportError(f"cannot open UDP socket: {e}") from e

    def close(self) -> None:
        if self._sock:
            self._sock.close()
            self._sock = None

    @property
    def is_open(self) -> bool:
        return self._sock is not None

    def write(self, data: bytes, **meta: Any) -> None:
        if not self._sock:
            raise TransportError("socket is not open")
        self._sock.sendto(data, (meta.get("host", self.host), int(meta.get("port", self.port))))

    def read(self, timeout: float) -> list[Frame]:
        if not self._sock:
            raise TransportError("socket is not open")
        r, _, _ = select.select([self._sock], [], [], timeout)
        frames = []
        while r:
            try:
                data, addr = self._sock.recvfrom(65536)
            except (BlockingIOError, ConnectionResetError):
                break
            frames.append(Frame(data, {"from": f"{addr[0]}:{addr[1]}"}))
            r, _, _ = select.select([self._sock], [], [], 0)
        return frames

    def describe(self) -> dict[str, Any]:
        local = self._sock.getsockname()[1] if self._sock else self.local_port
        return {"kind": self.kind, "host": self.host, "port": self.port, "local_port": local}
