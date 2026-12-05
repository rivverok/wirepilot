"""Logix tag access (ControlLogix, CompactLogix, GuardLogix, Micro800) per Rockwell 1756-PM020
"Logix 5000 Controllers Data Access".

Services on a symbolic tag path (ANSI extended symbolic segments, plus element segments for
array indices):
  0x4C Read Tag             data: element count UINT
  0x4D Write Tag            data: type UINT [+ structure handle UINT], element count UINT, values
  0x52 Read Tag Fragmented  data: element count UINT, byte offset UDINT; status 0x06 = more follows
  0x53 Write Tag Fragmented data: type [+ handle], element count UINT, byte offset UDINT, values
  0x4E Read Modify Write    data: mask size UINT, OR mask, AND mask (bit writes inside integers)
  0x55 Get_Instance_Attribute_List on the Symbol object 0x6B (tag list), status 0x06 = more follows
Read replies carry the data type: UINT atomic type code, or 0x02A0 followed by the structure handle.

Routing: ControlLogix needs a route to the CPU slot ("1,<slot>"); CompactLogix answers on
"1,0" (and usually also with no route); Micro800 has no backplane: use an empty route.
"""

from __future__ import annotations

import re
import struct
from typing import Any

from . import ProtocolError
from .cip import CipClient, CipError, CipReply, element_segment, instance_segment, class_segment, request, symbolic_segment, describe_status

READ_TAG = 0x4C
WRITE_TAG = 0x4D
READ_MODIFY_WRITE = 0x4E
READ_TAG_FRAGMENTED = 0x52
WRITE_TAG_FRAGMENTED = 0x53
GET_INSTANCE_ATTRIBUTE_LIST = 0x55

SYMBOL_CLASS = 0x6B
TEMPLATE_CLASS = 0x6C
STRUCT_TYPE = 0x02A0
STRING_HANDLE = 0x0FCE  # structure handle of the built-in Logix STRING (LEN DINT + DATA SINT[82])

#: Atomic types: code -> (name, struct format, size)
ATOMIC: dict[int, tuple[str, str, int]] = {
    0xC1: ("BOOL", "<B", 1),
    0xC2: ("SINT", "<b", 1),
    0xC3: ("INT", "<h", 2),
    0xC4: ("DINT", "<i", 4),
    0xC5: ("LINT", "<q", 8),
    0xC6: ("USINT", "<B", 1),
    0xC7: ("UINT", "<H", 2),
    0xC8: ("UDINT", "<I", 4),
    0xC9: ("ULINT", "<Q", 8),
    0xCA: ("REAL", "<f", 4),
    0xCB: ("LREAL", "<d", 8),
    0xCC: ("STIME", "<i", 4),
    0xCD: ("DATE", "<H", 2),
    0xCE: ("TIME_OF_DAY", "<I", 4),
    0xD1: ("BYTE", "<B", 1),
    0xD2: ("WORD", "<H", 2),
    0xD3: ("DWORD", "<I", 4),
    0xD4: ("LWORD", "<Q", 8),
    0xDB: ("TIME", "<i", 4),
}
STRING_TYPES = {0xD0: "STRING (UINT length)", 0xDA: "SHORT_STRING (Micro800 STRING)"}
TYPE_BY_NAME = {v[0]: k for k, v in ATOMIC.items()}

# Request sizes that fit an unconnected message (~504 bytes) with headroom.
UNCONNECTED_CHUNK = 400


class LogixError(ProtocolError):
    pass


# --------------------------------------------------------------------------- tag paths


def split_tag(tag: str) -> tuple[list[tuple[str, list[int]]], int | None]:
    """'Program:Main.Recipe[2,1].Steps[0].Time.5' -> segments [(name, indices)...] and a bit number
    (a trailing numeric member addresses one bit of an integer)."""
    tag = tag.strip()
    if not tag:
        raise ValueError("empty tag name")
    parts: list[str] = []
    depth = 0
    cur = ""
    for ch in tag:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "." and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    if depth:
        raise ValueError(f"unbalanced brackets in tag {tag!r}")
    bit = None
    if len(parts) > 1 and parts[-1].isdigit():
        bit = int(parts.pop())
    segs = []
    for p in parts:
        m = re.fullmatch(r"([A-Za-z_][\w:]*)(?:\[([\d,\s]+)\])?", p.strip())
        if not m:
            raise ValueError(f"bad tag segment {p!r} in {tag!r} (names start with a letter or _; indices are numbers in [ ])")
        idx = [int(x) for x in m.group(2).split(",")] if m.group(2) else []
        segs.append((m.group(1), idx))
    return segs, bit


def tag_path(tag: str) -> tuple[bytes, int | None]:
    segs, bit = split_tag(tag)
    path = b""
    for name, idx in segs:
        path += symbolic_segment(name)
        for i in idx:
            path += element_segment(i)
    return path, bit


# --------------------------------------------------------------------------- values


def type_name(code: int, handle: int | None = None) -> str:
    if code == STRUCT_TYPE:
        return "STRING" if handle == STRING_HANDLE else f"STRUCT(handle 0x{handle or 0:04X})"
    if code in ATOMIC:
        return ATOMIC[code][0]
    return STRING_TYPES.get(code, f"0x{code:04X}")


def split_type(data: bytes) -> tuple[int, int | None, bytes]:
    if len(data) < 2:
        raise LogixError("reply has no data type field")
    code = struct.unpack("<H", data[:2])[0]
    if code == STRUCT_TYPE:
        return code, struct.unpack("<H", data[2:4])[0], data[4:]
    return code, None, data[2:]


def type_bytes(code: int, handle: int | None) -> bytes:
    return struct.pack("<H", code) + (struct.pack("<H", handle or 0) if code == STRUCT_TYPE else b"")


def decode_values(code: int, handle: int | None, data: bytes, count: int = 1) -> list[Any]:
    if code in ATOMIC:
        name, fmt, size = ATOMIC[code]
        vals = [struct.unpack(fmt, data[i : i + size])[0] for i in range(0, len(data) - size + 1, size)]
        if code == 0xC1:
            vals = [bool(v) for v in vals]
        return vals[:count] if count else vals
    if code == STRUCT_TYPE and handle == STRING_HANDLE:
        out = []
        for i in range(0, len(data) - 3, 88):
            ln = max(0, min(struct.unpack("<i", data[i : i + 4])[0], 82))
            out.append(data[i + 4 : i + 4 + ln].decode("latin-1"))
        return out
    if code == 0xDA:
        return [data[1 : 1 + data[0]].decode("latin-1")] if data else [""]
    if code == 0xD0:
        ln = struct.unpack("<H", data[:2])[0] if len(data) >= 2 else 0
        return [data[2 : 2 + ln].decode("latin-1")]
    # structures and anything unknown: raw bytes per element
    if count and count > 1 and len(data) % count == 0:
        n = len(data) // count
        return [data[i : i + n].hex(" ") for i in range(0, len(data), n)]
    return [data.hex(" ")]


def encode_values(code: int, handle: int | None, values: list[Any]) -> bytes:
    if code in ATOMIC:
        name, fmt, size = ATOMIC[code]
        out = b""
        for v in values:
            if code == 0xC1:
                out += b"\xff" if (v if not isinstance(v, str) else v.lower() in ("1", "true", "on")) else b"\x00"
            elif code in (0xCA, 0xCB):
                out += struct.pack(fmt, float(v))
            else:
                iv = int(v, 0) if isinstance(v, str) else int(v)
                try:
                    out += struct.pack(fmt, iv)
                except struct.error:
                    raise ValueError(f"{v} does not fit in {name}") from None
        return out
    if code == STRUCT_TYPE and handle == STRING_HANDLE:
        out = b""
        for v in values:
            raw = str(v).encode("latin-1")
            if len(raw) > 82:
                raise ValueError("Logix STRING holds at most 82 characters")
            out += struct.pack("<i", len(raw)) + raw.ljust(82, b"\x00") + b"\x00\x00"
        return out
    if code == 0xDA:
        raw = str(values[0]).encode("latin-1")
        return bytes([len(raw)]) + raw
    # structures: values are hex strings of the raw element bytes (as returned by a read)
    return b"".join(bytes.fromhex(str(v).replace(" ", "")) for v in values)


# --------------------------------------------------------------------------- symbol type word


def decode_symbol_type(t: int) -> dict[str, Any]:
    """Symbol object attribute 2: bit 15 structure, bits 13-14 array dimensions, bit 12 system,
    bits 0-11 template instance (structures) or atomic type (bits 0-7) with bit position in 8-10 for BOOL."""
    out: dict[str, Any] = {"type_word": f"0x{t:04X}", "dimensions": (t >> 13) & 3}
    if t & 0x8000:
        out["structure"] = True
        out["template_instance"] = t & 0x0FFF
        out["type"] = f"STRUCT(template {t & 0x0FFF})"
    else:
        code = t & 0x00FF
        out["structure"] = False
        out["type"] = ATOMIC.get(code, (f"0x{code:02X}",))[0]
        if code == 0xC1:
            out["bit"] = (t >> 8) & 0x07
    if t & 0x1000:
        out["system"] = True
    return out


# --------------------------------------------------------------------------- client


class LogixClient:
    def __init__(self, cip: CipClient):
        self.cip = cip

    @property
    def chunk(self) -> int:
        cx = self.cip.session.connected
        if cx and self.cip._use_connected():
            return max(cx["size"] - 60, 100)
        return UNCONNECTED_CHUNK

    # -- raw services
    def _send(self, service: int, path: bytes, data: bytes) -> CipReply:
        return self.cip.send(request(service, path, data))

    def _check(self, rep: CipReply, service: int, tag: str, ok: tuple[int, ...] = (0,)) -> None:
        if rep.general not in ok:
            msg = describe_status(rep.general, rep.extended, service)
            if rep.general in (0x04, 0x05):
                msg += f". Tag {tag!r}: check spelling and scope (program tags are 'Program:<program>.<tag>'), and the route to the controller"
            raise CipError(msg, rep.general, rep.extended, rep)

    def read_raw(self, tag: str, count: int = 1) -> tuple[int, int | None, bytes, str]:
        """Read `count` elements; returns (type code, struct handle, data bytes, service used)."""
        path, bit = tag_path(tag)
        if count <= 1:
            rep = self._send(READ_TAG, path, struct.pack("<H", max(count, 1)))
            if rep.general == 0:
                code, handle, data = split_type(rep.data)
                return code, handle, data, "read_tag"
            if rep.general not in (0x06, 0x11):
                self._check(rep, READ_TAG, tag)
        try:
            return (*self._read_fragmented(path, count, tag), "read_tag_fragmented")
        except CipError as e:
            if e.general != 0x08:
                raise
            # Service not supported (some Micro800 firmware): fall back to plain Read Tag.
            rep = self._send(READ_TAG, path, struct.pack("<H", count))
            self._check(rep, READ_TAG, tag)
            code, handle, data = split_type(rep.data)
            return code, handle, data, "read_tag"

    def _read_fragmented(self, path: bytes, count: int, tag: str) -> tuple[int, int | None, bytes]:
        data = b""
        code = handle = None
        for _ in range(100000):
            rep = self._send(READ_TAG_FRAGMENTED, path, struct.pack("<HI", count, len(data)))
            self._check(rep, READ_TAG_FRAGMENTED, tag, ok=(0, 0x06))
            code, handle, chunk = split_type(rep.data)
            data += chunk
            if rep.general == 0:
                return code, handle, data
            if not chunk:
                raise LogixError("Read Tag Fragmented returned partial status with no data")
        raise LogixError("Read Tag Fragmented did not finish")

    # -- public
    def read(self, tag: str, count: int = 1) -> dict[str, Any]:
        _path, bit = tag_path(tag)
        code, handle, data, svc = self.read_raw(tag if bit is None else tag.rsplit(".", 1)[0], count)
        values = decode_values(code, handle, data, count)
        out: dict[str, Any] = {"tag": tag, "type": type_name(code, handle), "type_code": f"0x{code:04X}", "count": count, "service": svc}
        if handle is not None:
            out["structure_handle"] = f"0x{handle:04X}"
        if bit is not None:
            if code not in ATOMIC or code in (0xCA, 0xCB):
                raise LogixError(f"{tag}: bit access needs an integer tag, {tag.rsplit('.', 1)[0]} is {type_name(code, handle)}")
            out["value"] = bool(int(values[0]) >> bit & 1)
            out["word_value"] = values[0]
            return out
        out["value"] = values[0] if count == 1 and values else values
        if code == 0xD3:
            out["bits"] = [[bool(v >> b & 1) for b in range(32)] for v in values] if count > 1 else [bool(values[0] >> b & 1) for b in range(32)]
        if code == STRUCT_TYPE and handle != STRING_HANDLE:
            out["note"] = "structure returned as raw bytes; read individual members (Tag.Member) for decoded values"
        out["raw"] = data[:512].hex(" ") + (" ..." if len(data) > 512 else "")
        return out

    def read_many(self, tags: list[str]) -> list[dict[str, Any]]:
        """Read several single-element tags in Multiple Service Packets (batches of up to 20)."""
        results: list[dict[str, Any]] = []
        for start in range(0, len(tags), 20):
            batch = tags[start : start + 20]
            reqs = []
            bits = []
            for t in batch:
                path, bit = tag_path(t)
                if bit is not None:
                    path, _ = tag_path(t.rsplit(".", 1)[0])
                bits.append(bit)
                reqs.append(request(READ_TAG, path, struct.pack("<H", 1)))
            try:
                replies = self.cip.multiple(reqs)
            except CipError as e:
                if e.general not in (0x08, 0x11, 0x1A, 0x1B):
                    raise
                replies = []
            if len(replies) != len(batch):
                for t in batch:  # Multiple Service Packet unsupported or too large: one by one
                    try:
                        results.append(self.read(t))
                    except (CipError, LogixError) as e:
                        results.append({"tag": t, "error": str(e)})
                continue
            for t, bit, rep in zip(batch, bits, replies):
                if rep.general:
                    results.append({"tag": t, "error": describe_status(rep.general, rep.extended, READ_TAG)})
                    continue
                code, handle, data = split_type(rep.data)
                vals = decode_values(code, handle, data, 1)
                item: dict[str, Any] = {"tag": t, "type": type_name(code, handle)}
                if bit is not None:
                    item["value"] = bool(int(vals[0]) >> bit & 1)
                else:
                    item["value"] = vals[0] if vals else None
                results.append(item)
        return results

    def write(self, tag: str, values: list[Any], data_type: str | None = None, structure_handle: int | None = None) -> dict[str, Any]:
        path, bit = tag_path(tag)
        if bit is not None:
            return self._write_bit(tag, path, bit, values[0])
        if data_type:
            dt = data_type.upper()
            if dt == "STRING":
                code, handle = STRUCT_TYPE, STRING_HANDLE
            elif dt in TYPE_BY_NAME:
                code, handle = TYPE_BY_NAME[dt], None
            elif dt.startswith("STRUCT"):
                if structure_handle is None:
                    raise ValueError("writing a structure needs structure_handle (read the tag first to learn it)")
                code, handle = STRUCT_TYPE, structure_handle
            else:
                raise ValueError(f"unknown data_type {data_type!r}; use one of {', '.join(sorted(TYPE_BY_NAME))}, STRING")
        else:
            code, handle, _d, _s = self.read_raw(tag, 1)
        payload = encode_values(code, handle, values)
        count = len(values)
        if len(payload) <= self.chunk:
            rep = self._send(WRITE_TAG, path, type_bytes(code, handle) + struct.pack("<H", count) + payload)
            self._check(rep, WRITE_TAG, tag)
            service = "write_tag"
        else:
            elem = len(payload) // count
            step = max(elem, (self.chunk // elem) * elem)
            for off in range(0, len(payload), step):
                rep = self._send(WRITE_TAG_FRAGMENTED, path, type_bytes(code, handle) + struct.pack("<HI", count, off) + payload[off : off + step])
                self._check(rep, WRITE_TAG_FRAGMENTED, tag)
            service = "write_tag_fragmented"
        return {"tag": tag, "type": type_name(code, handle), "count": count, "written": values if count > 1 else values[0], "service": service}

    def _write_bit(self, tag: str, path: bytes, bit: int, value: Any) -> dict[str, Any]:
        base = tag.rsplit(".", 1)[0]
        base_path, _ = tag_path(base)
        code, handle, _d, _s = self.read_raw(base, 1)
        if code not in ATOMIC or code in (0xCA, 0xCB, 0xC1):
            raise LogixError(f"bit write needs an integer tag; {base} is {type_name(code, handle)}")
        size = ATOMIC[code][2]
        if bit >= size * 8:
            raise ValueError(f"bit {bit} is outside {type_name(code)} ({size * 8} bits)")
        on = value if not isinstance(value, str) else value.lower() in ("1", "true", "on")
        full = (1 << (size * 8)) - 1
        or_mask = (1 << bit) if on else 0
        and_mask = full if on else full & ~(1 << bit)
        data = struct.pack("<H", size) + or_mask.to_bytes(size, "little") + and_mask.to_bytes(size, "little")
        rep = self._send(READ_MODIFY_WRITE, base_path, data)
        self._check(rep, READ_MODIFY_WRITE, tag)
        return {"tag": tag, "type": "BOOL (bit of " + type_name(code) + ")", "written": bool(on), "service": "read_modify_write"}

    def tag_list(self, program: str | None = None, details: bool = False) -> list[dict[str, Any]]:
        """Symbols at controller scope (program None) or in one program ('MainProgram' or 'Program:MainProgram')."""
        prefix = b""
        if program:
            pname = program if program.startswith("Program:") else f"Program:{program}"
            prefix = symbolic_segment(pname)
        attrs = [1, 2, 7, 8] if details else [1, 2]
        req_data = struct.pack("<H", len(attrs)) + b"".join(struct.pack("<H", a) for a in attrs)
        out: list[dict[str, Any]] = []
        instance = 0
        for _ in range(10000):
            # 16-bit instance segment (25 00 lo hi) as in the 1756-PM020 example, even for small numbers.
            inst_seg = bytes([0x25, 0x00]) + struct.pack("<H", instance) if instance <= 0xFFFF else instance_segment(instance)
            path = prefix + class_segment(SYMBOL_CLASS) + inst_seg
            rep = self._send(GET_INSTANCE_ATTRIBUTE_LIST, path, req_data)
            self._check(rep, GET_INSTANCE_ATTRIBUTE_LIST, program or "(controller tags)", ok=(0, 0x06))
            d = rep.data
            i = 0
            last = None
            while i + 6 <= len(d):
                inst = struct.unpack("<I", d[i : i + 4])[0]
                nlen = struct.unpack("<H", d[i + 4 : i + 6])[0]
                name = d[i + 6 : i + 6 + nlen].decode("latin-1", "replace")
                i += 6 + nlen
                t = struct.unpack("<H", d[i : i + 2])[0]
                i += 2
                item: dict[str, Any] = {"name": name, "instance": inst, **decode_symbol_type(t)}
                if details:
                    item["element_size"] = struct.unpack("<H", d[i : i + 2])[0]
                    item["array_dims"] = list(struct.unpack("<III", d[i + 2 : i + 14]))
                    i += 14
                out.append(item)
                last = inst
            if rep.general == 0 or last is None:
                break
            instance = last + 1
        return out


def classify_symbol(name: str) -> str:
    """'program', 'io' (module tags Local:1:I), 'system' (__x, Map:, Task:, Cxn:, Routine:) or 'tag'."""
    if name.startswith("Program:"):
        return "program"
    if name.startswith("__"):
        return "system"
    if ":" in name:
        return "io" if re.fullmatch(r"[^:]+:\d+:[IOCS]", name) else "system"
    return "tag"
