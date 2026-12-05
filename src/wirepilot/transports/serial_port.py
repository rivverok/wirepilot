"""Serial transport: RS-232, RS-485, RS-422 and TTL UARTs through any USB adapter or on-board UART.

Built on pyserial, so the port can also be a pyserial URL: loop:// (loopback),
socket://host:port (raw TCP serial server), rfc2217://host:port (Telnet COM port control).
"""

from __future__ import annotations

import time
from typing import Any

import serial
from serial import rs485

from .base import Frame, Transport, TransportError

PARITY = {"N": serial.PARITY_NONE, "E": serial.PARITY_EVEN, "O": serial.PARITY_ODD, "M": serial.PARITY_MARK, "S": serial.PARITY_SPACE}
STOPBITS = {1: serial.STOPBITS_ONE, 1.5: serial.STOPBITS_ONE_POINT_FIVE, 2: serial.STOPBITS_TWO}


def parse_framing(spec: str) -> dict[str, Any]:
    """'8N1', '7E1', '8E2' -> bytesize/parity/stopbits."""
    spec = spec.strip().upper()
    if len(spec) < 3 or not spec[0].isdigit() or spec[1] not in PARITY:
        raise ValueError(f"framing must look like 8N1, 7E1, 8O2: got {spec!r}")
    return {"bytesize": int(spec[0]), "parity": spec[1], "stopbits": float(spec[2:]) if "." in spec[2:] else int(spec[2:])}


class SerialTransport(Transport):
    kind = "serial"

    def __init__(
        self,
        port: str,
        baudrate: int = 9600,
        bytesize: int = 8,
        parity: str = "N",
        stopbits: float = 1,
        rtscts: bool = False,
        xonxoff: bool = False,
        dsrdtr: bool = False,
        rs485_rts_control: bool = False,
        framing: str | None = None,
    ):
        if framing:
            f = parse_framing(framing)
            bytesize, parity, stopbits = f["bytesize"], f["parity"], f["stopbits"]
        self.port = port
        self.settings = {
            "baudrate": int(baudrate),
            "bytesize": int(bytesize),
            "parity": parity.upper()[0],
            "stopbits": stopbits,
            "rtscts": rtscts,
            "xonxoff": xonxoff,
            "dsrdtr": dsrdtr,
        }
        self.rs485_rts_control = rs485_rts_control
        self._ser: serial.SerialBase | None = None

    def open(self) -> None:
        s = self.settings
        try:
            self._ser = serial.serial_for_url(
                self.port,
                baudrate=s["baudrate"],
                bytesize=s["bytesize"],
                parity=PARITY[s["parity"]],
                stopbits=STOPBITS[s["stopbits"]],
                rtscts=s["rtscts"],
                xonxoff=s["xonxoff"],
                dsrdtr=s["dsrdtr"],
                timeout=0,
                write_timeout=2,
            )
        except (serial.SerialException, ValueError) as e:
            raise TransportError(f"cannot open {self.port}: {e}") from e
        if self.rs485_rts_control:
            # Kernel RS-485 mode (Linux): RTS drives the transceiver DE pin around each write.
            try:
                self._ser.rs485_mode = rs485.RS485Settings(rts_level_for_tx=True, rts_level_for_rx=False)
            except (AttributeError, ValueError, serial.SerialException) as e:
                raise TransportError(f"RS-485 RTS control not supported on this port/OS: {e}") from e

    def close(self) -> None:
        if self._ser is not None:
            try:
                self._ser.close()
            finally:
                self._ser = None

    @property
    def is_open(self) -> bool:
        return self._ser is not None and self._ser.is_open

    def write(self, data: bytes, **meta: Any) -> None:
        if not self._ser:
            raise TransportError("port is not open")
        self._ser.write(data)
        self._ser.flush()

    def read(self, timeout: float) -> list[Frame]:
        if not self._ser:
            raise TransportError("port is not open")
        deadline = time.monotonic() + timeout
        while True:
            try:
                n = self._ser.in_waiting
            except (serial.SerialException, OSError) as e:
                raise TransportError(f"{self.port}: {e}") from e
            if n:
                return [Frame(self._ser.read(n))]
            if time.monotonic() >= deadline:
                return []
            time.sleep(0.002)

    def describe(self) -> dict[str, Any]:
        s = self.settings
        stop = s["stopbits"]
        return {
            "kind": self.kind,
            "port": self.port,
            **s,
            "framing": f"{s['bytesize']}{s['parity']}{stop:g}" if isinstance(stop, float) else f"{s['bytesize']}{s['parity']}{stop}",
            "rs485_rts_control": self.rs485_rts_control,
        }

    def configure(self, **settings: Any) -> dict[str, Any]:
        if "framing" in settings and settings["framing"]:
            settings.update(parse_framing(settings.pop("framing")))
        settings.pop("framing", None)
        for k, v in settings.items():
            if v is None:
                continue
            if k not in self.settings:
                raise TransportError(f"unknown serial setting {k!r}")
            if k == "parity":
                v = str(v).upper()[0]
            self.settings[k] = v
        if self._ser:
            s = self.settings
            self._ser.baudrate = int(s["baudrate"])
            self._ser.bytesize = int(s["bytesize"])
            self._ser.parity = PARITY[s["parity"]]
            self._ser.stopbits = STOPBITS[s["stopbits"]]
            self._ser.rtscts = s["rtscts"]
            self._ser.xonxoff = s["xonxoff"]
            self._ser.dsrdtr = s["dsrdtr"]
            self._ser.reset_input_buffer()
        return self.describe()

    def control(self, rts: bool | None = None, dtr: bool | None = None, send_break: float | None = None) -> dict[str, Any]:
        if not self._ser:
            raise TransportError("port is not open")
        if rts is not None:
            self._ser.rts = rts
        if dtr is not None:
            self._ser.dtr = dtr
        if send_break:
            self._ser.send_break(duration=send_break)
        out: dict[str, Any] = {"rts": self._ser.rts, "dtr": self._ser.dtr}
        for name in ("cts", "dsr", "ri", "cd"):
            try:
                out[name] = getattr(self._ser, name)
            except (serial.SerialException, NotImplementedError, OSError, AttributeError):
                out[name] = None
        return out
