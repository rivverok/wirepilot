"""Pre-made commands ("recipes") for people who are not protocol experts.

recipes.yaml holds categories of recipes. A recipe is one tool call, or a few in sequence:

  id, title, explain        plain-language name and help
  tool | steps              one tool, or steps: [{tool, args?, bind?}] run in order
  needs                     connection kind: none, serial, can, tcp, udp, net (tcp/udp),
                            stream (serial/tcp/udp), any
  open                      defaults for opening that connection: port, baudrate, framing, bitrate, kind
  protocols                 library protocol ids it applies to (device pages, hookup_guide)
  args                      fixed arguments
  ask                       fields: {name, label, type, default?, required?, help?, placeholder?, options?,
                            choices?, choices_tag?}
                            type: int (hex accepted), float, text, bool, select, ints, texts, json
                            choices: a pick list from presets.yaml (standard objects, parameters, messages),
                            shown as a searchable drop-down that still accepts a typed value
  danger, confirm_arg       confirmation text; argument set to true once the user confirmed
  quick                     offered in the terminal for a connection of the right kind
  device_categories         only offered on device pages of these library categories (plc, ac-drive, ...)

Every step gets the fixed args, the asked values whose names are its parameters, the connection,
and (bind: {param: result_key}) values from the previous step's result.

device_commands() turns a library device interface into ready-to-run commands: one per register
in the device's register map, plus the recipes for its protocol with the device's defaults filled in.
"""

from __future__ import annotations

import copy
import functools
import inspect
import re
from pathlib import Path
from typing import Any, Callable

import yaml

RECIPE_FILE = Path(__file__).with_name("recipes.yaml")

NEEDS = {
    "none": [],
    "serial": ["serial", "sim"],
    "can": ["can"],
    "tcp": ["tcp"],
    "udp": ["udp"],
    "net": ["tcp", "udp"],
    "stream": ["serial", "sim", "tcp", "udp"],
    "any": ["serial", "sim", "tcp", "udp", "can"],
}
FIELD_TYPES = {"int", "float", "text", "bool", "select", "ints", "texts", "json"}

# library interface `defaults` keys that are called differently in tool parameters
DEFAULT_ALIASES = {"outstation_address": "outstation", "master_address": "master", "polling_address": "address", "ams_port": "target_port", "plc_address": "plc", "node": "node"}
MODBUS_PROTOCOLS = {"modbus-rtu", "modbus-tcp", "modbus-ascii"}
DTYPE_REGISTERS = {"uint32": 2, "int32": 2, "float32": 2, "float64": 4}


@functools.lru_cache(maxsize=1)
def _load() -> dict[str, Any]:
    data = yaml.safe_load(RECIPE_FILE.read_text(encoding="utf-8")) or {}
    for cat in data.get("categories", []):
        for r in cat.get("recipes", []):
            r["category"] = cat["id"]
            if "tool" in r and "steps" not in r:
                r["steps"] = [{"tool": r["tool"], "args": r.get("args", {})}]
            else:
                for s in r.get("steps", []):
                    s.setdefault("args", {})
                    if r.get("args"):
                        s["args"] = {**r["args"], **s["args"]}
            r.setdefault("ask", [])
            r.setdefault("needs", "none")
    return data


def load_recipes() -> dict[str, Any]:
    """Everything the web UI needs: categories with their recipes, the connection kinds per `needs`,
    and the pick lists the recipe fields use."""
    from . import presets

    cats = copy.deepcopy(_load().get("categories", []))
    used = {a["choices"] for c in cats for r in c["recipes"] for a in r["ask"] if a.get("choices")}
    lists = {k: v for k, v in presets.all_lists().items() if k in used}
    return {"needs": NEEDS, "categories": cats, "lists": lists}


def all_recipes() -> list[dict[str, Any]]:
    return [r for cat in _load().get("categories", []) for r in cat.get("recipes", [])]


def get_recipe(recipe_id: str) -> dict[str, Any]:
    for r in all_recipes():
        if r["id"] == recipe_id:
            return r
    raise KeyError(f"no recipe {recipe_id!r}")


# ---------------------------------------------------------------------------------------- checks


def validate(tools: dict[str, Callable[..., Any]], protocol_ids: set[str] | None = None) -> list[str]:
    """Problems in recipes.yaml: unknown tools, arguments or protocols, missing required values."""
    errors: list[str] = []
    seen: set[str] = set()
    for r in all_recipes():
        rid = r.get("id", "?")
        if rid in seen:
            errors.append(f"{rid}: duplicate id")
        seen.add(rid)
        for key in ("title", "explain"):
            if not r.get(key):
                errors.append(f"{rid}: no {key}")
        if r["needs"] not in NEEDS:
            errors.append(f"{rid}: needs {r['needs']!r} unknown")
        if not r.get("steps"):
            errors.append(f"{rid}: no tool or steps")
        ask_names = {a.get("name") for a in r["ask"]}
        used_asks: set[str] = set()
        for a in r["ask"]:
            if a.get("type") not in FIELD_TYPES:
                errors.append(f"{rid}: field {a.get('name')} has type {a.get('type')!r}")
            if a.get("type") == "select" and not a.get("options"):
                errors.append(f"{rid}: select {a.get('name')} has no options")
            if not a.get("label"):
                errors.append(f"{rid}: field {a.get('name')} has no label")
            if a.get("choices_tag") and not a.get("choices"):
                errors.append(f"{rid}: field {a.get('name')} has choices_tag but no choices")
        for i, step in enumerate(r.get("steps", [])):
            fn = tools.get(step.get("tool", ""))
            if fn is None:
                errors.append(f"{rid}: no tool {step.get('tool')!r}")
                continue
            params = inspect.signature(fn).parameters
            for k in step["args"]:
                if k not in params:
                    errors.append(f"{rid}: {step['tool']} has no parameter {k!r}")
            for k in step.get("bind", {}):
                if k not in params:
                    errors.append(f"{rid}: {step['tool']} has no parameter {k!r} to bind")
                if i == 0:
                    errors.append(f"{rid}: the first step cannot bind results")
            used_asks |= ask_names & set(params)
            has_conn = "connection" in params
            if has_conn and r["needs"] == "none":
                errors.append(f"{rid}: {step['tool']} needs a connection but needs is 'none'")
            for p in params.values():
                if p.default is inspect.Parameter.empty and p.name != "connection":
                    if p.name not in step["args"] and p.name not in ask_names and p.name not in step.get("bind", {}):
                        errors.append(f"{rid}: {step['tool']} requires {p.name!r}")
            if r.get("confirm_arg") and r["confirm_arg"] not in params:
                errors.append(f"{rid}: confirm_arg {r['confirm_arg']!r} is not a parameter of {step['tool']}")
        for name in ask_names - used_asks:
            errors.append(f"{rid}: field {name!r} is not a parameter of any step")
        if protocol_ids is not None:
            for p in r.get("protocols", []):
                if p not in protocol_ids:
                    errors.append(f"{rid}: unknown protocol {p!r}")
    from . import presets

    errors += presets.validate(all_recipes())
    return errors


# ---------------------------------------------------------------------------------------- device commands


def _as_int(v: Any) -> int | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and re.fullmatch(r"\s*(0x[0-9a-fA-F]+|\d+)\s*", v):
        return int(v.strip(), 0)
    return None


def _fill(field: dict[str, Any], value: Any) -> Any:
    """value from a library entry, if it fits the field's type."""
    t = field.get("type")
    if t == "int":
        return _as_int(value)
    if t == "float":
        return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None
    if t == "text":
        return value if isinstance(value, (str, int)) and not isinstance(value, bool) else None
    if t == "select":
        allowed = [o[0] for o in field.get("options", [])]
        for cand in (value, _as_int(value), str(value)):
            if cand in allowed:
                return cand
        return None
    return None


def prefill_values(defaults: dict[str, Any] | None) -> dict[str, Any]:
    out = {}
    for k, v in (defaults or {}).items():
        out[DEFAULT_ALIASES.get(k, k)] = v
    return out


@functools.lru_cache(maxsize=1)
def _tool_defaults() -> dict[str, dict[str, Any]]:
    """Each tool's parameter defaults (to leave out arguments that change nothing)."""
    from .connection import ConnectionManager
    from .tools import build_toolbox

    tb = build_toolbox(ConnectionManager())
    return {n: {p.name: p.default for p in inspect.signature(f).parameters.values() if p.default is not inspect.Parameter.empty} for n, f in tb.items()}


def _is_tool_default(r: dict[str, Any], name: str, value: Any) -> bool:
    defaults = _tool_defaults()
    steps = [s for s in r["steps"] if name in defaults.get(s["tool"], {}) or name in s["args"]]
    return bool(steps) and all(name not in s["args"] and defaults[s["tool"]].get(name, object()) == value for s in steps)


def _recipe_command(r: dict[str, Any], values: dict[str, Any]) -> dict[str, Any]:
    filled: dict[str, Any] = {}
    missing = []
    for a in r["ask"]:
        v = _fill(a, values[a["name"]]) if a["name"] in values else None
        if v is None:
            v = a.get("default")
        if v is None:
            if a.get("required"):
                missing.append(a["name"])
            continue
        if not a.get("required") and _is_tool_default(r, a["name"], v):
            continue
        filled[a["name"]] = v
    cmd: dict[str, Any] = {"title": r["title"], "recipe": r["id"], "needs": r["needs"]}
    if len(r["steps"]) == 1:
        cmd["tool"] = r["steps"][0]["tool"]
        cmd["arguments"] = {**r["steps"][0]["args"], **filled}
    else:
        cmd["steps"] = [{"tool": s["tool"], **({"args": s["args"]} if s["args"] else {}), **({"bind": s["bind"]} if s.get("bind") else {})} for s in r["steps"]]
        cmd["arguments"] = filled
    if missing:
        cmd["fill_in"] = missing
    if r.get("danger"):
        cmd["danger"] = r["danger"]
    return cmd


def _modbus_address(r: dict[str, Any], regs: dict[str, Any]) -> tuple[int | None, int]:
    note = str(regs.get("note", "")).lower()
    fc = _as_int(r.get("fc")) or _as_int(regs.get("fc")) or (4 if ("fc04" in note or "fc 04" in note or "input register" in note) else 3)
    reg = _as_int(r.get("register"))
    if reg is not None and 30001 <= reg <= 39999:
        fc = _as_int(r.get("fc")) or 4
    elif reg is not None and 40001 <= reg <= 49999:
        fc = _as_int(r.get("fc")) or 3
    addr = _as_int(r.get("address"))
    if addr is None and reg is not None:
        if 30001 <= reg <= 39999:
            addr = reg - 30001
        elif 40001 <= reg <= 49999:
            addr = reg - 40001
    return addr, fc


def register_commands(dev: dict[str, Any], iface: dict[str, Any], values: dict[str, Any]) -> list[dict[str, Any]]:
    regs = dev.get("registers")
    if not isinstance(regs, dict):
        return []
    proto = iface.get("protocol")
    out = []
    for name, r in regs.items():
        if not isinstance(r, dict):
            continue
        access = str(r.get("access", "read")).lower()
        if "write" in access and "read" not in access:
            continue
        label = name.replace("_", " ")
        units = f" ({r['units']})" if isinstance(r.get("units"), str) and len(r["units"]) < 40 else ""
        if proto in MODBUS_PROTOCOLS:
            addr, fc = _modbus_address(r, regs)
            if addr is None:
                continue
            dtype = r.get("dtype") if r.get("dtype") in DTYPE_REGISTERS or r.get("dtype") in ("int16", "uint16") else "uint16"
            args: dict[str, Any] = {"unit": _as_int(values.get("unit")) or 1, "address": addr, "count": DTYPE_REGISTERS.get(dtype, 1), "fc": fc, "mode": {"modbus-tcp": "tcp", "modbus-ascii": "ascii"}.get(proto, "rtu")}
            if dtype != "uint16":
                args["dtype"] = dtype
            out.append({"title": f"Read {label}{units}", "tool": "modbus_read", "needs": "tcp" if proto == "modbus-tcp" else "serial", "arguments": args, "from": "register map"})
        elif proto == "snmp" and r.get("oid"):
            out.append({"title": f"Read {label}{units}", "tool": "snmp_get", "needs": "udp", "arguments": {"oids": [str(r["oid"])], "community": values.get("community", "public")}, "from": "register map"})
    return out


def device_commands(dev: dict[str, Any], iface: dict[str, Any]) -> list[dict[str, Any]]:
    """Ready-to-run commands for one interface of a library device (connection not included)."""
    values = prefill_values(iface.get("defaults"))
    cmds = register_commands(dev, iface, values)
    proto = iface.get("protocol")
    for r in all_recipes():
        if proto and proto in r.get("protocols", []):
            if r.get("device_categories") and dev.get("category") not in r["device_categories"]:
                continue
            cmds.append(_recipe_command(r, values))
    return cmds


def protocol_commands(protocol_id: str) -> list[dict[str, Any]]:
    return [_recipe_command(r, {}) for r in all_recipes() if protocol_id in r.get("protocols", [])]
