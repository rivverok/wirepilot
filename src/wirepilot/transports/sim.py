"""Simulated endpoints, for trying the tool (and letting an AI practise) without hardware.

device:
  echo    returns every byte written (like a TX-RX jumper)
  modbus  Modbus RTU server. Answers only when the line settings match its own
          (default 19200 8E1, unit 1), otherwise returns line noise, so autobaud
          and line scans can be exercised.
  scpi    SCPI instrument answering *IDN?, *RST, SYST:ERR?, MEAS:VOLT? and friends.
"""

from __future__ import annotations

import random
import threading
import time
from collections import deque
from typing import Any

from ..protocols.modbus import ModbusDataStore, rtu_crc_ok, rtu_frame
from .base import Frame, Transport, TransportError


class SimTransport(Transport):
    kind = "sim"

    def __init__(
        self,
        device: str = "echo",
        baudrate: int = 19200,
        parity: str = "E",
        bytesize: int = 8,
        stopbits: float = 1,
        unit: int = 1,
        device_baudrate: int = 19200,
        device_parity: str = "E",
        latency: float = 0.005,
        **_: Any,
    ):
        if device not in ("echo", "modbus", "scpi"):
            raise TransportError("sim device must be echo, modbus or scpi")
        self.device = device
        self.settings = {"baudrate": int(baudrate), "parity": parity.upper()[0], "bytesize": int(bytesize), "stopbits": stopbits}
        self.unit = int(unit)
        self.device_baudrate = int(device_baudrate)
        self.device_parity = device_parity.upper()[0]
        self.latency = latency
        self.store = ModbusDataStore()
        # A plausible register map: 0..9 counters, 100 = setpoint, 200.. = "frequency" etc.
        for i in range(10):
            self.store.holding[i] = i * 11
        self.store.holding[100] = 600  # 60.0 Hz setpoint x10
        self.store.inputs[0] = 2305  # 230.5 V
        self.store.inputs[1] = 125  # 12.5 A
        self._rx: deque[bytes] = deque()
        self._inbuf = bytearray()
        self._open = False
        self._lock = threading.Lock()
        self._rng = random.Random(1)
        self._scpi_errors: deque[str] = deque()

    def open(self) -> None:
        self._open = True

    def close(self) -> None:
        self._open = False

    @property
    def is_open(self) -> bool:
        return self._open

    def _line_matches(self) -> bool:
        if self.device == "echo":
            return True
        if self.device == "scpi":
            return self.settings["baudrate"] == self.device_baudrate
        return self.settings["baudrate"] == self.device_baudrate and self.settings["parity"] == self.device_parity

    def write(self, data: bytes, **meta: Any) -> None:
        if not self._open:
            raise TransportError("sim is not open")
        with self._lock:
            if self.device == "echo":
                self._rx.append(bytes(data))
                return
            if not self._line_matches():
                # Wrong baud/parity: the device sees garbage, and what comes back (if anything) is noise.
                if self._rng.random() < 0.5:
                    self._rx.append(bytes(self._rng.choice([0x00, 0xFF, 0xF8, 0x80, 0xFE, 0x7F]) for _ in range(self._rng.randint(1, 6))))
                return
            self._inbuf.extend(data)
            if self.device == "modbus":
                self._handle_modbus()
            else:
                self._handle_scpi()

    def _handle_modbus(self) -> None:
        buf = bytes(self._inbuf)
        # Accept the shortest prefix that forms a valid RTU frame.
        for n in range(4, len(buf) + 1):
            if rtu_crc_ok(buf[:n]):
                frame = buf[:n]
                del self._inbuf[:n]
                unit, pdu = frame[0], frame[1:-2]
                if unit not in (self.unit, 0):
                    return
                rsp = self.store.process(pdu)
                if unit != 0:
                    time.sleep(self.latency)
                    self._rx.append(rtu_frame(self.unit, rsp))
                return
        if len(self._inbuf) > 512:
            self._inbuf.clear()

    def _handle_scpi(self) -> None:
        while b"\n" in self._inbuf:
            line, _, rest = bytes(self._inbuf).partition(b"\n")
            self._inbuf[:] = rest
            cmd = line.strip().decode("ascii", "replace").upper()
            reply = None
            if cmd == "*IDN?":
                reply = "ARWIC,WIREPILOT-SIM-DMM,0001,0.1"
            elif cmd in ("*RST", "*CLS"):
                self._scpi_errors.clear()
            elif cmd in ("SYST:ERR?", "SYSTEM:ERROR?"):
                reply = self._scpi_errors.popleft() if self._scpi_errors else '+0,"No error"'
            elif cmd.startswith("MEAS:VOLT") or cmd.startswith("MEASURE:VOLTAGE"):
                reply = f"{12.0 + self._rng.uniform(-0.01, 0.01):+.6E}"
            elif cmd.startswith("MEAS:CURR"):
                reply = f"{0.5 + self._rng.uniform(-0.001, 0.001):+.6E}"
            elif cmd == "*OPC?":
                reply = "1"
            elif cmd:
                self._scpi_errors.append('-113,"Undefined header"')
            if reply is not None:
                self._rx.append(reply.encode() + b"\n")

    def read(self, timeout: float) -> list[Frame]:
        deadline = time.monotonic() + timeout
        while True:
            with self._lock:
                if self._rx:
                    data = b"".join(self._rx)
                    self._rx.clear()
                    return [Frame(data)]
            if time.monotonic() >= deadline:
                return []
            time.sleep(0.002)

    def describe(self) -> dict[str, Any]:
        s = self.settings
        return {"kind": self.kind, "device": self.device, **s, "framing": f"{s['bytesize']}{s['parity']}{s['stopbits']}", "port": f"sim:{self.device}"}

    def configure(self, **settings: Any) -> dict[str, Any]:
        from .serial_port import parse_framing

        if settings.get("framing"):
            settings.update(parse_framing(settings["framing"]))
        settings.pop("framing", None)
        for k, v in settings.items():
            if v is None:
                continue
            if k in self.settings:
                self.settings[k] = str(v).upper()[0] if k == "parity" else v
        self._inbuf.clear()
        return self.describe()

    def control(self, **lines: Any) -> dict[str, Any]:
        return {"rts": None, "dtr": None, "note": "simulated port has no control lines"}

