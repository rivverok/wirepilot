"""Checksums and CRCs used by serial and fieldbus protocols, plus a tool that finds which one a frame uses."""

from __future__ import annotations

import binascii
from dataclasses import dataclass
from typing import Callable


def _crc_generic(data: bytes, width: int, poly: int, init: int, refin: bool, refout: bool, xorout: int) -> int:
    top = 1 << (width - 1)
    mask = (1 << width) - 1
    crc = init
    for byte in data:
        if refin:
            byte = int(f"{byte:08b}"[::-1], 2)
        crc ^= byte << (width - 8) if width >= 8 else byte >> (8 - width)
        for _ in range(8):
            crc = ((crc << 1) ^ poly) & mask if crc & top else (crc << 1) & mask
    if refout:
        crc = int(f"{crc:0{width}b}"[::-1], 2)
    return crc ^ xorout


def crc16_modbus(data: bytes) -> int:
    """CRC-16/MODBUS (poly 0x8005 reflected, init 0xFFFF). Sent low byte first."""
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def lrc(data: bytes) -> int:
    """Modbus ASCII LRC: two's complement of the 8-bit sum."""
    return (-sum(data)) & 0xFF


def xor8(data: bytes) -> int:
    """XOR of all bytes (BCC): Siemens USS, many vendor protocols."""
    x = 0
    for b in data:
        x ^= b
    return x


def sum8(data: bytes) -> int:
    return sum(data) & 0xFF


def sum16(data: bytes) -> int:
    return sum(data) & 0xFFFF


@dataclass(frozen=True)
class Algorithm:
    name: str
    width: int  # bits
    fn: Callable[[bytes], int]
    note: str = ""


def _mk(width, poly, init, refin, refout, xorout):
    return lambda d: _crc_generic(d, width, poly, init, refin, refout, xorout)


ALGORITHMS: dict[str, Algorithm] = {
    a.name: a
    for a in [
        Algorithm("sum8", 8, sum8, "8-bit sum"),
        Algorithm("sum8_twos", 8, lrc, "two's complement 8-bit sum (Modbus ASCII LRC)"),
        Algorithm("sum8_ones", 8, lambda d: (~sum(d)) & 0xFF, "one's complement 8-bit sum"),
        Algorithm("xor8", 8, xor8, "XOR of all bytes / BCC (USS, many vendor protocols)"),
        Algorithm("sum16", 16, sum16, "16-bit sum"),
        Algorithm("crc8", 8, _mk(8, 0x07, 0x00, False, False, 0x00), "CRC-8 (SMBus PEC)"),
        Algorithm("crc8_maxim", 8, _mk(8, 0x31, 0x00, True, True, 0x00), "CRC-8/MAXIM (1-Wire)"),
        Algorithm("crc8_sae_j1850", 8, _mk(8, 0x1D, 0xFF, False, False, 0xFF), "CRC-8/SAE-J1850 (automotive)"),
        Algorithm("crc16_modbus", 16, crc16_modbus, "CRC-16/MODBUS (Modbus RTU, many drives)"),
        Algorithm("crc16_ccitt_false", 16, _mk(16, 0x1021, 0xFFFF, False, False, 0x0000), "CRC-16/CCITT-FALSE"),
        Algorithm("crc16_xmodem", 16, _mk(16, 0x1021, 0x0000, False, False, 0x0000), "CRC-16/XMODEM"),
        Algorithm("crc16_kermit", 16, _mk(16, 0x1021, 0x0000, True, True, 0x0000), "CRC-16/KERMIT"),
        Algorithm("crc16_x25", 16, _mk(16, 0x1021, 0xFFFF, True, True, 0xFFFF), "CRC-16/X-25 (HDLC)"),
        Algorithm("crc16_arc", 16, _mk(16, 0x8005, 0x0000, True, True, 0x0000), "CRC-16/ARC"),
        Algorithm("crc16_dnp", 16, _mk(16, 0x3D65, 0x0000, True, True, 0xFFFF), "CRC-16/DNP (DNP3)"),
        Algorithm("crc16_usb", 16, _mk(16, 0x8005, 0xFFFF, True, True, 0xFFFF), "CRC-16/USB"),
        Algorithm("crc32", 32, lambda d: binascii.crc32(d) & 0xFFFFFFFF, "CRC-32 (Ethernet, zip)"),
        Algorithm("crc32c", 32, _mk(32, 0x1EDC6F41, 0xFFFFFFFF, True, True, 0xFFFFFFFF), "CRC-32C (Castagnoli)"),
    ]
}


def compute(data: bytes, algorithm: str | None = None) -> dict[str, dict]:
    """Compute one algorithm or all of them. Values are given as int, hex, and the byte order variants."""
    names = [algorithm] if algorithm else list(ALGORITHMS)
    out = {}
    for name in names:
        if name not in ALGORITHMS:
            raise ValueError(f"unknown algorithm {name!r}; known: {', '.join(ALGORITHMS)}")
        alg = ALGORITHMS[name]
        v = alg.fn(data)
        nbytes = alg.width // 8
        out[name] = {
            "value": v,
            "hex": f"0x{v:0{nbytes * 2}X}",
            "bytes_big_endian": v.to_bytes(nbytes, "big").hex(" "),
            "bytes_little_endian": v.to_bytes(nbytes, "little").hex(" "),
            "note": alg.note,
        }
    return out


def identify(frame: bytes, max_skip_start: int = 2, max_skip_end: int = 2) -> list[dict]:
    """Find which checksum makes `frame` valid.

    Assumes the check value sits at the end of the frame, optionally followed by up to
    `max_skip_end` trailer bytes (ETX, CR LF) and covering the frame after up to
    `max_skip_start` header bytes (STX, address). Returns every match, most plausible first.
    """
    matches = []
    for alg in ALGORITHMS.values():
        n = alg.width // 8
        for skip_end in range(0, max_skip_end + 1):
            end = len(frame) - skip_end
            if end - n < 1:
                continue
            check = frame[end - n : end]
            for skip_start in range(0, max_skip_start + 1):
                body = frame[skip_start : end - n]
                if len(body) < 1:
                    continue
                v = alg.fn(body)
                for order in ("big", "little") if n > 1 else ("big",):
                    if v.to_bytes(n, order) == check:
                        matches.append(
                            {
                                "algorithm": alg.name,
                                "note": alg.note,
                                "byte_order": order if n > 1 else "n/a",
                                "covers_bytes": [skip_start, end - n - 1],
                                "check_bytes": [end - n, end - 1],
                                "trailer_bytes": skip_end,
                                "score": alg.width * 4 - skip_start - skip_end,
                            }
                        )
    # Wider checks are much less likely to match by chance.
    matches.sort(key=lambda m: -m["score"])
    for m in matches:
        del m["score"]
    return matches
