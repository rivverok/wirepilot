"""CAN transport through python-can.

interface examples:
  socketcan  channel=can0        Raspberry Pi with an MCP2515 HAT, or any USB adapter on Linux (gs_usb/candleLight, PCAN, Kvaser all appear as can0)
  pcan       channel=PCAN_USBBUS1  PEAK PCAN-USB on Windows
  gs_usb     channel=0             candleLight / CANable (candleLight firmware) on Windows, via libusb
  slcan      channel=COM5@115200   CANable (slcan firmware), Lawicel-style serial adapters
  kvaser     channel=0
  virtual    channel=test          in-process bus for testing
"""

from __future__ import annotations

from typing import Any

from .base import Frame, Transport, TransportError


class CanTransport(Transport):
    kind = "can"
    framed = True

    def __init__(self, interface: str, channel: str, bitrate: int | None = 500000, fd: bool = False, data_bitrate: int | None = None, receive_own_messages: bool = False):
        self.interface = interface
        self.channel = channel
        self.bitrate = bitrate
        self.fd = fd
        self.data_bitrate = data_bitrate
        self.receive_own_messages = receive_own_messages
        self._bus = None

    def open(self) -> None:
        try:
            import can  # noqa: F401
        except ImportError as e:
            raise TransportError("python-can is not installed: pip install 'wirepilot[can]'") from e
        import can

        kwargs: dict[str, Any] = {"interface": self.interface, "channel": self.channel, "receive_own_messages": self.receive_own_messages}
        if self.bitrate and self.interface not in ("virtual", "socketcan"):
            kwargs["bitrate"] = self.bitrate
        if self.fd:
            kwargs["fd"] = True
            if self.data_bitrate:
                kwargs["data_bitrate"] = self.data_bitrate
        try:
            self._bus = can.Bus(**kwargs)
        except Exception as e:  # python-can raises many backend-specific types
            hint = ""
            if self.interface == "socketcan":
                hint = f" (bring the interface up first: sudo ip link set {self.channel} up type can bitrate {self.bitrate})"
            raise TransportError(f"cannot open CAN {self.interface}:{self.channel}: {e}{hint}") from e

    def close(self) -> None:
        if self._bus is not None:
            try:
                self._bus.shutdown()
            finally:
                self._bus = None

    @property
    def is_open(self) -> bool:
        return self._bus is not None

    def write(self, data: bytes, **meta: Any) -> None:
        import can

        if self._bus is None:
            raise TransportError("CAN bus is not open")
        if "can_id" not in meta:
            raise TransportError("CAN writes need can_id")
        can_id = int(meta["can_id"])
        ext = bool(meta.get("extended", can_id > 0x7FF))
        msg = can.Message(
            arbitration_id=can_id,
            data=data,
            is_extended_id=ext,
            is_remote_frame=bool(meta.get("rtr", False)),
            is_fd=bool(meta.get("fd", self.fd and len(data) > 8)),
            bitrate_switch=bool(meta.get("brs", False)),
        )
        try:
            self._bus.send(msg, timeout=1.0)
        except Exception as e:
            raise TransportError(f"CAN send failed (no other node acking? wrong bitrate? bus-off?): {e}") from e

    def read(self, timeout: float) -> list[Frame]:
        if self._bus is None:
            raise TransportError("CAN bus is not open")
        frames = []
        msg = self._bus.recv(timeout)
        while msg is not None:
            frames.append(
                Frame(
                    bytes(msg.data),
                    {
                        "can_id": msg.arbitration_id,
                        "extended": msg.is_extended_id,
                        "rtr": msg.is_remote_frame,
                        "error_frame": msg.is_error_frame,
                        "fd": msg.is_fd,
                        "dlc": msg.dlc,
                    },
                )
            )
            msg = self._bus.recv(0)
        return frames

    def describe(self) -> dict[str, Any]:
        out = {"kind": self.kind, "interface": self.interface, "channel": self.channel, "bitrate": self.bitrate, "fd": self.fd}
        if self._bus is not None:
            try:
                out["state"] = str(self._bus.state.name)
            except Exception:
                pass
        return out
