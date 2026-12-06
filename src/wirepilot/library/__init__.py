"""Device, adapter and protocol knowledge base.

Every entry is one YAML file:
  library/devices/<vendor>-<model>.yaml    an endpoint: interfaces, protocols, defaults, hookup, registers, troubleshooting
  library/adapters/<name>.yaml             a USB/HAT converter: what it bridges, USB ids, drivers, wiring notes
  library/protocols/<name>.yaml            a protocol: physical layers, default line settings, how to talk to it here

Extra folders can be added with the WIREPILOT_LIBRARY environment variable
(os.pathsep-separated); entries there override built-in ones with the same id.
Adding a device is adding a file: see docs/adding-devices.md.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

BUILTIN = Path(__file__).parent
KINDS = ("devices", "adapters", "protocols")


@dataclass
class Library:
    devices: dict[str, dict[str, Any]] = field(default_factory=dict)
    adapters: dict[str, dict[str, Any]] = field(default_factory=dict)
    protocols: dict[str, dict[str, Any]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    @classmethod
    def load(cls, extra: list[str | Path] | None = None) -> "Library":
        lib = cls()
        roots = [BUILTIN]
        env = os.environ.get("WIREPILOT_LIBRARY")
        if env:
            roots += [Path(p) for p in env.split(os.pathsep) if p]
        roots += [Path(p) for p in (extra or [])]
        for root in roots:
            for kind in KINDS:
                folder = root / kind
                if not folder.is_dir():
                    continue
                for f in sorted(folder.glob("*.yaml")):
                    try:
                        entry = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
                    except yaml.YAMLError as e:
                        lib.errors.append(f"{f}: {e}")
                        continue
                    entry.setdefault("id", f.stem)
                    entry["_file"] = str(f)
                    getattr(lib, kind)[entry["id"]] = entry
        return lib

    # ------------------------------------------------------------------ lookup
    def search(self, query: str = "", kind: str | None = None, limit: int = 25) -> list[dict[str, Any]]:
        """Word search over id, vendor, model, aliases, protocols, interfaces and summary."""
        words = [w for w in re.split(r"\W+", query.lower()) if w]
        results = []
        for k in KINDS if kind is None else (kind,):
            for eid, e in getattr(self, k).items():
                hay = " ".join(
                    str(x)
                    for x in [eid, e.get("vendor"), e.get("model"), e.get("name"), e.get("summary"), " ".join(e.get("aliases", [])), " ".join(e.get("protocols", [])), " ".join(i.get("type", "") for i in e.get("interfaces", []) if isinstance(i, dict)), e.get("category")]
                    if x
                ).lower()
                score = sum(2 if re.search(rf"\b{re.escape(w)}\b", hay) else (1 if w in hay else 0) for w in words) if words else 1
                if score and (not words or all(w in hay for w in words) or score >= len(words)):
                    results.append({"kind": k[:-1], "id": eid, "name": e.get("name") or f"{e.get('vendor', '')} {e.get('model', '')}".strip(), "summary": e.get("summary", ""), "verified": e.get("verified", False), "_score": score})
        results.sort(key=lambda r: -r["_score"])
        for r in results:
            del r["_score"]
        return results[:limit]

    def get(self, entry_id: str) -> tuple[str, dict[str, Any]]:
        for k in KINDS:
            if entry_id in getattr(self, k):
                return k[:-1], getattr(self, k)[entry_id]
        hits = self.search(entry_id, limit=1)
        if hits:
            return hits[0]["kind"], getattr(self, hits[0]["kind"] + "s")[hits[0]["id"]]
        raise KeyError(f"no library entry {entry_id!r}")

    def adapters_for_usb(self, vid: int | None, pid: int | None) -> list[dict[str, Any]]:
        """Adapters built on the USB chip with this id (several products share a chip)."""
        if vid is None or pid is None:
            return []
        key = f"{vid:04x}:{pid:04x}"
        return [a for a in self.adapters.values() if key in [str(u).lower() for u in a.get("usb_ids", [])]]

    def adapters_for(self, interface_type: str, host: str = "pc") -> list[dict[str, Any]]:
        """Adapters that provide `interface_type` (rs485, rs232, can, ...) on `host` (pc or pi)."""
        out = []
        for a in self.adapters.values():
            if interface_type in a.get("provides", []) and host in a.get("hosts", ["pc", "pi"]):
                out.append(a)
        out.sort(key=lambda a: a.get("rank", 50))
        return out

    # ------------------------------------------------------------------ hookup
    def hookup(self, device_id: str, host: str = "pc", interface: str | None = None) -> dict[str, Any]:
        """Everything needed to go from 'I have this device' to talking to it:
        which port on the device, which adapter, wiring, line settings, device-side settings,
        and the commands to run here."""
        kind, dev = self.get(device_id)
        if kind != "device":
            raise KeyError(f"{device_id!r} is a {kind}, not a device")
        ifaces = dev.get("interfaces", [])
        if interface:
            ifaces = [i for i in ifaces if interface.lower() in (i.get("type", "") + " " + i.get("protocol", "")).lower()] or ifaces
        plans = []
        for iface in ifaces:
            t = iface.get("type", "")
            proto = iface.get("protocol")
            plan: dict[str, Any] = {
                "interface": t,
                "protocol": proto,
                "device_port": iface.get("port"),
                "connector": iface.get("connector"),
                "pinout": iface.get("pinout"),
                "line_settings": iface.get("defaults"),
                "device_settings": iface.get("device_settings"),
                "wiring": iface.get("wiring"),
                "termination": iface.get("termination"),
                "notes": iface.get("notes"),
            }
            if t in ("ethernet",):
                plan["adapter"] = {"name": "Ethernet cable / switch", "notes": "Put this computer on the device's subnet. Use tcp_probe / enip_discover to find it."}
            else:
                cands = self.adapters_for(t, host)
                plan["suggested_adapters"] = [{"id": a["id"], "name": a.get("name"), "why": a.get("summary", ""), "driver": a.get("drivers", {}).get("windows" if host == "pc" else "linux")} for a in cands[:3]]
            p = self.protocols.get(proto or "") if proto else None
            if p:
                plan["protocol_info"] = {"summary": p.get("summary"), "tools": p.get("tools")}
            from ..recipes import device_commands

            plan["commands"] = device_commands(dev, iface) or None
            plans.append({k: v for k, v in plan.items() if v is not None})
        return {
            "id": dev["id"],
            "device": dev.get("name") or f"{dev.get('vendor')} {dev.get('model')}",
            "summary": dev.get("summary"),
            "category": dev.get("category"),
            "verified": dev.get("verified", False),
            "verification_note": None if dev.get("verified") else "This entry has not been confirmed on real hardware. Check pin numbers and parameter numbers against the manual before wiring.",
            "host": host,
            "plans": plans,
            "first_steps": dev.get("first_steps", []),
            "troubleshooting": dev.get("troubleshooting", []),
            "references": dev.get("references", []),
            "register_notes": dev["registers"].get("note") if isinstance(dev.get("registers"), dict) else None,
            "commands_note": "Each plan's `commands` are tool calls ready for run_tool once a connection is open (add its id as `connection` when the tool takes one); `fill_in` lists values to ask the user for.",
        }


_LIB: Library | None = None


def get_library(reload: bool = False) -> Library:
    global _LIB
    if _LIB is None or reload:
        _LIB = Library.load()
    return _LIB
