"""Pick lists for recipe fields: the standard objects, parameters and messages a compliant device supports.

presets.yaml holds `lists`, keyed by id:

  title     what the list holds (shown above the drop-down)
  source    where the entries come from (standard, manual family), shown with the list
  hex       show integer values as hex with at least this many digits
  entries   [{value, label, detail?, show?, set?, tags?}]
  groups    [{name, entries}] instead of entries, to group them under headings
  generate  name of a generator below: the entries come from a protocol module's own table
  notes     {value: detail} added to generated entries
  top       values of generated entries listed first, under "Most used"

An entry: `value` goes into the field; `label` names it; `detail` explains it; `show` replaces the
value in the list display (e.g. "30/5" for a DNP3 group/variation); `set` fills other fields of
the same recipe when it is picked ({subindex: 4, dtype: u32}); `tags` let a field offer only some
entries.

A recipe field uses a list with `choices: <list id>`, and `choices_tag: <tag>` to offer only the
entries with that tag. The field stays editable: a value that is not in the list can be typed.
"""

from __future__ import annotations

import copy
import functools
from pathlib import Path
from typing import Any, Callable

import yaml

PRESET_FILE = Path(__file__).with_name("presets.yaml")
CHOICE_FIELD_TYPES = {"int", "text", "ints", "texts"}


# ---------------------------------------------------------------------------------------- generators


def _cap(s: str) -> str:
    return s[:1].upper() + s[1:]


def _obd_pids() -> list[dict[str, Any]]:
    from .protocols import obd2

    out = []
    for pid, (name, nbytes, unit, _dec) in sorted(obd2.PIDS.items()):
        detail = f"Unit {unit}. " if unit else ""
        detail += f"{nbytes} data byte{'s' if nbytes != 1 else ''}."
        out.append({"value": pid, "label": _cap(name), "detail": detail})
    return out


def _elm_obd_requests() -> list[dict[str, Any]]:
    from .protocols import obd2

    out = [
        {"value": "03", "label": "Stored trouble codes (service 03)", "detail": "The codes that turn the check-engine light on.", "group": "Trouble codes"},
        {"value": "07", "label": "Pending trouble codes (service 07)", "detail": "Faults seen in the current or last drive cycle, not yet confirmed.", "group": "Trouble codes"},
        {"value": "0A", "label": "Permanent trouble codes (service 0A)", "detail": "Codes that clearing cannot erase; they go after the monitor passes.", "group": "Trouble codes"},
    ]
    for it, (name, _kind) in sorted(obd2.INFO_TYPES.items()):
        out.append({"value": f"09{it:02X}", "label": _cap(name), "detail": "Service 09 vehicle information.", "group": "Vehicle information (service 09)"})
    for pid, (name, _n, unit, _dec) in sorted(obd2.PIDS.items()):
        out.append({"value": f"01{pid:02X}", "label": _cap(name), "detail": f"Service 01 PID 0x{pid:02X}" + (f", {unit}" if unit else "") + ".", "group": "Live data (service 01)"})
    return out


def _uds_dids() -> list[dict[str, Any]]:
    from .protocols import uds

    return [{"value": did, "label": _cap(name), "detail": f"ISO 14229-1 identifier, decoded as {kind}."} for did, (name, kind) in sorted(uds.DIDS.items())]


# PGNs that are protocol plumbing or commands, not data a node answers a request with
_J1939_NOT_REQUESTABLE = {0, 256, 59392, 59904, 60160, 60416, 65240}


def _j1939_pgns() -> list[dict[str, Any]]:
    from .protocols import j1939

    return [{"value": pgn, "label": name, "detail": f"PGN {pgn} (0x{pgn:04X})."} for pgn, name in sorted(j1939.PGN_NAMES.items()) if pgn not in _J1939_NOT_REQUESTABLE]


def _j1939_addresses() -> list[dict[str, Any]]:
    from .protocols import j1939

    return [{"value": a, "label": _cap(name), "detail": f"J1939 preferred address {a}."} for a, name in sorted(j1939.ADDRESS_NAMES.items()) if a != 254]


def _n2k_pgns() -> list[dict[str, Any]]:
    from .protocols import nmea2000

    skip = {59392, 59904, 60160, 60416, 65240, 126208}
    return [{"value": pgn, "label": _cap(name), "detail": f"PGN {pgn}."} for pgn, name in sorted(nmea2000.PGN_NAMES.items()) if pgn not in skip]


def _j1587_pids() -> list[dict[str, Any]]:
    from .protocols import j1708

    return [{"value": pid, "label": _cap(name), "detail": f"J1587 PID {pid}" + (f", {unit}" if unit and unit not in ("ascii", "PID") else "") + "."} for pid, (name, unit, _s, _sg) in sorted(j1708.PIDS.items()) if pid != 0]


def _bacnet_object_types() -> list[dict[str, Any]]:
    from .protocols import bacnet

    abbrev = {v: k.upper() for k, v in bacnet.OBJECT_ABBREV.items()}
    return [{"value": name, "label": _cap(name.replace("-", " ")), "detail": f"Object type {n}" + (f", short form {abbrev[n]}" if n in abbrev else "") + "."} for n, name in sorted(bacnet.OBJECT_TYPES.items())]


def _bacnet_properties() -> list[dict[str, Any]]:
    from .protocols import bacnet

    return [{"value": name, "label": _cap(name.replace("-", " ")), "detail": f"Property {n}."} for n, name in sorted(bacnet.PROPERTIES.items(), key=lambda kv: kv[1])]


def _dnp3_objects() -> list[dict[str, Any]]:
    from .protocols import dnp3

    out = []
    groups = sorted({g for g, _v in dnp3.OBJECTS})
    for g in groups:
        gname = dnp3.GROUP_NAMES.get(g, f"Group {g}")
        if g in (12, 41):  # commands, not readable
            continue
        out.append({"value": g, "show": f"{g}/0", "label": f"{gname}: any variation", "detail": "The outstation answers in its default variation.", "set": {"variation": 0}, "group": gname})
        for (gg, v), (_size, _kind, name) in sorted(dnp3.OBJECTS.items()):
            if gg == g:
                out.append({"value": g, "show": f"{g}/{v}", "label": name, "set": {"variation": v}, "group": gname})
    return out


GENERATORS: dict[str, Callable[[], list[dict[str, Any]]]] = {
    "obd-pids": _obd_pids,
    "elm-obd-requests": _elm_obd_requests,
    "uds-dids": _uds_dids,
    "j1939-pgns": _j1939_pgns,
    "j1939-addresses": _j1939_addresses,
    "n2k-pgns": _n2k_pgns,
    "j1587-pids": _j1587_pids,
    "bacnet-object-types": _bacnet_object_types,
    "bacnet-properties": _bacnet_properties,
    "dnp3-objects": _dnp3_objects,
}


# ---------------------------------------------------------------------------------------- loading


def _build(list_id: str, spec: dict[str, Any]) -> dict[str, Any]:
    out = {k: spec[k] for k in ("title", "source", "hex") if k in spec}
    entries: list[dict[str, Any]] = []
    if "generate" in spec:
        entries = [dict(e) for e in GENERATORS[spec["generate"]]()]
        notes = spec.get("notes") or {}
        for e in entries:
            if e["value"] in notes:
                e["detail"] = notes[e["value"]] + (" " + e["detail"] if e.get("detail") else "")
        top = spec.get("top") or []
        if top:
            first = [e for t in top for e in entries if e["value"] == t]
            for e in first:
                e["group"] = "Most used"
            entries = first + [e for e in entries if e["value"] not in top]
    for e in spec.get("entries") or []:
        entries.append(dict(e))
    for g in spec.get("groups") or []:
        for e in g.get("entries") or []:
            entries.append({**e, "group": g["name"]})
    out["entries"] = entries
    out["id"] = list_id
    return out


@functools.lru_cache(maxsize=1)
def _load() -> dict[str, dict[str, Any]]:
    data = yaml.safe_load(PRESET_FILE.read_text(encoding="utf-8")) or {}
    return {lid: _build(lid, spec or {}) for lid, spec in (data.get("lists") or {}).items()}


def all_lists() -> dict[str, dict[str, Any]]:
    return copy.deepcopy(_load())


def get_list(list_id: str) -> dict[str, Any]:
    return _load()[list_id]


# ---------------------------------------------------------------------------------------- checks


def _fits(ftype: str, value: Any) -> bool:
    if ftype in ("int", "ints"):
        return isinstance(value, int) and not isinstance(value, bool)
    return isinstance(value, str)


def _set_fits(field: dict[str, Any], value: Any) -> bool:
    """A value an entry's `set` puts into another field: a select must offer it; "" empties a field."""
    t = field.get("type")
    if t == "select":
        return any(o[0] == value for o in field.get("options", []))
    if value == "" and not field.get("required"):
        return True
    if t == "float":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if t == "bool":
        return isinstance(value, bool)
    return _fits(t if t in CHOICE_FIELD_TYPES else "text", value) if t != "json" else True


def validate(recipes: list[dict[str, Any]]) -> list[str]:
    """Problems in presets.yaml and in the recipe fields that use it."""
    errors: list[str] = []
    lists = _load()
    used: dict[str, set[str]] = {}  # list id -> field names of the recipes using it (for `set`)
    for lid, spec in (yaml.safe_load(PRESET_FILE.read_text(encoding="utf-8")) or {}).get("lists", {}).items():
        if "generate" in spec and spec["generate"] not in GENERATORS:
            errors.append(f"list {lid}: no generator {spec['generate']!r}")
    for lid, lst in lists.items():
        if not lst.get("title"):
            errors.append(f"list {lid}: no title")
        if not lst["entries"]:
            errors.append(f"list {lid}: no entries")
        for e in lst["entries"]:
            if "value" not in e or not e.get("label"):
                errors.append(f"list {lid}: entry {e!r} needs value and label")
    for r in recipes:
        rid = r.get("id", "?")
        names = {a.get("name") for a in r.get("ask", [])}
        for a in r.get("ask", []):
            lid = a.get("choices")
            if lid is None:
                continue
            if lid not in lists:
                errors.append(f"{rid}: field {a.get('name')} uses unknown list {lid!r}")
                continue
            if a.get("type") not in CHOICE_FIELD_TYPES:
                errors.append(f"{rid}: field {a.get('name')} of type {a.get('type')!r} cannot have choices")
                continue
            entries = lists[lid]["entries"]
            tag = a.get("choices_tag")
            if tag is not None:
                entries = [e for e in entries if tag in (e.get("tags") or [])]
                if not entries:
                    errors.append(f"{rid}: no entry of list {lid} has tag {tag!r}")
            fields = {f.get("name"): f for f in r.get("ask", [])}
            for e in entries:
                if not _fits(a["type"], e.get("value")):
                    errors.append(f"{rid}: list {lid} value {e.get('value')!r} does not fit field type {a['type']}")
                for k, v in (e.get("set") or {}).items():
                    if k in fields and not _set_fits(fields[k], v):
                        errors.append(f"{rid}: list {lid} entry {e.get('show') or e.get('value')!r} sets {k}={v!r}, which field {k} cannot take")
            used.setdefault(lid, set()).update(names)
    for lid, lst in lists.items():
        if lid not in used:
            errors.append(f"list {lid}: not used by any recipe")
            continue
        for e in lst["entries"]:
            for k in e.get("set") or {}:
                if k not in used[lid]:
                    errors.append(f"list {lid}: entry {e.get('value')!r} sets {k!r}, which no recipe using the list asks for")
    return errors
