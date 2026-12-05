"""Siemens USS protocol (drives such as SINAMICS V20, MICROMASTER 4): frame build and parse.

Frame: STX(0x02) LGE ADR <PKW> <PZD> BCC
  LGE = number of bytes after LGE (ADR + net data + BCC)
  ADR = bits 0-4 slave address (0-31), bit 5 broadcast, bit 6 mirror
  PKW = PKE (AK in bits 12-15, PNU low 11 bits) IND PWE1 PWE2  (4 words, the usual "PKW 4" setting)
  PZD = STW/ZSW control/status word, HSW/HIW main setpoint/actual (2 words by default)
  BCC = XOR of all preceding bytes, STX included
Line: 8E1, baud set in the drive (V20 default 9600). Not yet exercised against a real drive.
"""

from __future__ import annotations

import struct
from typing import Any

from ..checksums import xor8

STX = 0x02

# Request IDs (AK) master -> drive
AK_REQUEST = {"none": 0, "read": 6, "write_ram_word": 2, "write_ram_dword": 3, "read_array": 6, "write_eeprom_word": 13, "write_eeprom_dword": 12}
AK_RESPONSE = {0: "no response", 1: "value (word)", 2: "value (double word)", 4: "value array word", 5: "value array dword", 7: "request cannot be executed", 8: "no master control authority"}


def build(address: int, pkw: tuple[int, int, int, int] = (0, 0, 0, 0), pzd: tuple[int, ...] = (0x047E, 0), broadcast: bool = False) -> bytes:
    adr = (address & 0x1F) | (0x20 if broadcast else 0)
    net = b"".join(struct.pack(">H", w & 0xFFFF) for w in (*pkw, *pzd))
    body = bytes([STX, len(net) + 2, adr]) + net
    return body + bytes([xor8(body)])


def pkw_read(pnu: int, index: int = 0) -> tuple[int, int, int, int]:
    """PKW words to read parameter `pnu` (index for arrays). PNU above 1999 uses the page select bit in IND."""
    page = 0x80 if pnu >= 2000 else 0
    return ((6 << 12) | (pnu % 2000 if page else pnu), (page << 8) | index, 0, 0)


def pkw_write(pnu: int, value: int, index: int = 0, eeprom: bool = False, dword: bool = False) -> tuple[int, int, int, int]:
    ak = (12 if dword else 13) if eeprom else (3 if dword else 2)
    page = 0x80 if pnu >= 2000 else 0
    hi, lo = ((value >> 16) & 0xFFFF, value & 0xFFFF) if dword else (0, value & 0xFFFF)
    return ((ak << 12) | (pnu % 2000 if page else pnu), (page << 8) | index, hi, lo)


def parse(frame: bytes, pkw_words: int = 4) -> dict[str, Any]:
    if len(frame) < 4 or frame[0] != STX:
        raise ValueError("USS frame must start with STX 0x02")
    lge = frame[1]
    if len(frame) < lge + 2:
        raise ValueError(f"frame shorter than LGE={lge} says")
    frame = frame[: lge + 2]
    if xor8(frame[:-1]) != frame[-1]:
        raise ValueError("bad BCC")
    adr = frame[2]
    net = frame[3:-1]
    words = list(struct.unpack(f">{len(net) // 2}H", net[: len(net) // 2 * 2]))
    out: dict[str, Any] = {"address": adr & 0x1F, "broadcast": bool(adr & 0x20), "mirror": bool(adr & 0x40), "words": [f"0x{w:04X}" for w in words]}
    if len(words) >= pkw_words:
        pke = words[0]
        out["pkw"] = {"ak": pke >> 12, "ak_meaning": AK_RESPONSE.get(pke >> 12, ""), "pnu": pke & 0x7FF, "ind": words[1], "pwe": words[2:pkw_words]}
        pzd = words[pkw_words:]
        if pzd:
            out["pzd"] = {"status_word": f"0x{pzd[0]:04X}", "main_actual": pzd[1] if len(pzd) > 1 else None, "extra": pzd[2:]}
    return out


def expected_length(buf: bytes) -> int | None:
    if len(buf) >= 2 and buf[0] == STX:
        return buf[1] + 2
    return None
