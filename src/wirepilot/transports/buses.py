"""I2C and SPI master access (Raspberry Pi and other Linux boards).

These buses are request/response with no unsolicited traffic, so they are used
directly rather than through a Connection with a reader thread.
"""

from __future__ import annotations

import sys
from typing import Any

from .base import TransportError

# Addresses the I2C spec reserves; scans skip them by default.
RESERVED_I2C = set(range(0x00, 0x08)) | set(range(0x78, 0x80))

KNOWN_I2C = {
    0x20: "MCP23017/MCP23008/PCF8574 I/O expander",
    0x27: "PCF8574 LCD backpack",
    0x3C: "SSD1306 OLED",
    0x3D: "SSD1306 OLED (alt)",
    0x40: "INA219/INA226 power monitor, PCA9685 PWM, HTU21D/SHT21",
    0x44: "SHT3x humidity",
    0x48: "ADS1115/ADS1015 ADC, TMP102, PCF8591",
    0x50: "24Cxx EEPROM",
    0x51: "PCF8563 RTC / EEPROM",
    0x57: "EEPROM on DS3231 modules",
    0x68: "DS1307/DS3231 RTC, MPU-6050 IMU",
    0x69: "MPU-6050 IMU (alt)",
    0x76: "BME280/BMP280",
    0x77: "BME280/BMP280/BMP180 (alt)",
}


def _need_linux(what: str) -> None:
    if not sys.platform.startswith("linux"):
        raise TransportError(f"{what} needs Linux (Raspberry Pi). On Windows use a USB adapter such as an FT232H or MCP2221 instead.")


class I2CBus:
    def __init__(self, bus: int = 1):
        _need_linux("I2C")
        try:
            from smbus2 import SMBus
        except ImportError as e:
            raise TransportError("smbus2 is not installed: pip install 'wirepilot[i2c]'") from e
        try:
            self._bus = SMBus(bus)
        except (FileNotFoundError, PermissionError) as e:
            raise TransportError(f"/dev/i2c-{bus}: {e}. Enable I2C with raspi-config and add the user to the i2c group.") from e
        self.bus = bus

    def close(self) -> None:
        self._bus.close()

    def scan(self, include_reserved: bool = False) -> list[dict[str, Any]]:
        found = []
        for addr in range(0x03 if include_reserved else 0x08, 0x78 if not include_reserved else 0x80):
            try:
                self._bus.read_byte(addr)
            except OSError:
                try:  # some devices (e.g. write-only) only ACK a quick write
                    self._bus.write_quick(addr)
                except OSError:
                    continue
            found.append({"address": f"0x{addr:02X}", "likely": KNOWN_I2C.get(addr, "")})
        return found

    def read(self, address: int, register: int | None, length: int) -> bytes:
        from smbus2 import i2c_msg

        if register is None:
            msg = i2c_msg.read(address, length)
            self._bus.i2c_rdwr(msg)
            return bytes(msg)
        w = i2c_msg.write(address, [register])
        r = i2c_msg.read(address, length)
        self._bus.i2c_rdwr(w, r)
        return bytes(r)

    def write(self, address: int, data: bytes, register: int | None = None) -> None:
        from smbus2 import i2c_msg

        payload = bytes([register]) + data if register is not None else data
        self._bus.i2c_rdwr(i2c_msg.write(address, payload))


class SPIBus:
    def __init__(self, bus: int = 0, device: int = 0, speed_hz: int = 500000, mode: int = 0):
        _need_linux("SPI")
        try:
            import spidev
        except ImportError as e:
            raise TransportError("spidev is not installed: pip install spidev") from e
        self._spi = spidev.SpiDev()
        try:
            self._spi.open(bus, device)
        except (FileNotFoundError, PermissionError) as e:
            raise TransportError(f"/dev/spidev{bus}.{device}: {e}. Enable SPI with raspi-config.") from e
        self._spi.max_speed_hz = speed_hz
        self._spi.mode = mode

    def transfer(self, data: bytes) -> bytes:
        return bytes(self._spi.xfer2(list(data)))

    def close(self) -> None:
        self._spi.close()
