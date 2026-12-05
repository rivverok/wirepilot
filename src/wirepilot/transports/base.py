"""Transport interface. A transport moves bytes (or frames, for CAN) to and from one endpoint."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Frame:
    data: bytes
    meta: dict[str, Any] = field(default_factory=dict)


class TransportError(RuntimeError):
    pass


class Transport:
    kind: str = "base"
    #: True when the link carries discrete messages (CAN) instead of a byte stream.
    framed: bool = False

    def open(self) -> None:
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError

    @property
    def is_open(self) -> bool:
        raise NotImplementedError

    def write(self, data: bytes, **meta: Any) -> None:
        raise NotImplementedError

    def read(self, timeout: float) -> list[Frame]:
        """Return whatever arrived within `timeout` seconds (possibly nothing)."""
        raise NotImplementedError

    def describe(self) -> dict[str, Any]:
        return {"kind": self.kind}

    def configure(self, **settings: Any) -> dict[str, Any]:
        raise TransportError(f"{self.kind} transport has no settings to change")

    def control(self, **lines: Any) -> dict[str, Any]:
        raise TransportError(f"{self.kind} transport has no control lines")
