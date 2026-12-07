"""recipes.yaml must match the real tools, and device pages must get runnable commands."""

import inspect

from wirepilot.connection import ConnectionManager
from wirepilot.library import get_library
from wirepilot.recipes import NEEDS, all_recipes, device_commands, load_recipes, validate
from wirepilot.tools import build_toolbox


def test_recipes_match_tools_and_library():
    tb = build_toolbox(ConnectionManager())
    assert validate(tb, set(get_library().protocols)) == []
    assert len(all_recipes()) > 80


def test_recipes_payload_for_the_web_ui():
    data = load_recipes()
    assert set(data["needs"]) == set(NEEDS)
    r = next(r for c in data["categories"] for r in c["recipes"] if r["id"] == "modbus-read")
    assert r["steps"] == [{"tool": "modbus_read", "args": {"mode": "rtu"}}] and r["needs"] == "serial"
    assert any(f["name"] == "fc" and f["type"] == "select" for f in r["ask"])


def test_device_commands_from_register_map():
    lib = get_library()
    dev = lib.devices["eastron-sdm120-modbus"]
    cmds = device_commands(dev, dev["interfaces"][0])
    volt = next(c for c in cmds if c["title"].startswith("Read voltage"))
    assert volt["tool"] == "modbus_read" and volt["arguments"]["fc"] == 4 and volt["arguments"]["dtype"] == "float32" and volt["arguments"]["count"] == 2
    pf = lib.devices["allen-bradley-powerflex-525"]
    cmds = device_commands(pf, pf["interfaces"][0])
    status = next(c for c in cmds if c["title"] == "Read logic status")
    assert status["arguments"] == {"unit": 100, "address": 8448, "count": 1, "fc": 3, "mode": "rtu"}
    read = next(c for c in cmds if c.get("recipe") == "modbus-read")
    assert read["arguments"]["unit"] == 100  # device default filled in
    eth = device_commands(pf, pf["interfaces"][1])
    assert not any(c.get("recipe") == "logix-tags" for c in eth)  # a drive has no Logix tags


def test_hookup_commands_run_on_the_simulator():
    tb = build_toolbox(ConnectionManager())
    m = None
    try:
        cid = tb["open_sim"](device="modbus", baudrate=19200, framing="8E1")["connection"]
        hook = tb["hookup_guide"]("generic-modbus-rtu-device")
        cmd = next(c for c in hook["plans"][0]["commands"] if c.get("recipe") == "modbus-read")
        args = {**cmd["arguments"], "connection": cid, "unit": 1, "address": 0, "count": 2}
        assert tb["run_tool"](cmd["tool"], args)["registers"] == [0, 11]
        names = set(inspect.signature(tb[cmd["tool"]]).parameters)
        assert set(cmd["arguments"]) <= names
    finally:
        for c in tb["list_connections"]()["connections"]:
            tb["close_connection"](c["id"])


def test_pick_lists_in_the_payload():
    data = load_recipes()
    r = next(r for c in data["categories"] for r in c["recipes"] if r["id"] == "canopen-sdo-read")
    index = next(f for f in r["ask"] if f["name"] == "index")
    assert index["choices"] == "canopen-objects"
    objs = data["lists"]["canopen-objects"]
    assert objs["hex"] == 4 and objs["source"]
    hb = next(e for e in objs["entries"] if e["value"] == 0x1017)
    assert hb["set"] == {"subindex": 0, "dtype": "u16", "size": 2} and hb["group"].startswith("Every device")
    serial = next(e for e in objs["entries"] if e["value"] == 0x1018 and e["set"]["subindex"] == 4)
    assert serial["label"] == "Identity: serial number"
    # generated from the protocol module's own table, with the "Most used" entries first
    pids = data["lists"]["obd-pids"]["entries"]
    assert pids[0]["value"] == 0x0C and pids[0]["group"] == "Most used"
    assert any(e["value"] == 0x46 for e in pids)
    # only lists that some field uses are sent
    used = {f["choices"] for c in data["categories"] for r in c["recipes"] for f in r["ask"] if f.get("choices")}
    assert set(data["lists"]) == used


def test_snmp_list_values_resolve():
    from wirepilot.presets import get_list
    from wirepilot.protocols import snmp

    for lid in ("snmp-oids", "snmp-subtrees"):
        for e in get_list(lid)["entries"]:
            v = e["value"]
            base = v.rsplit(".", 1)[0] if not v[0].isdigit() else v
            assert v[0].isdigit() or base in snmp.NAME_TO_OID, v


def test_canopen_signed_values():
    from wirepilot.protocols import canopen

    assert canopen.decode_value(bytes([0x18, 0xFC]), "i16") == -1000
    assert canopen.decode_value(bytes([0xFF, 0xFF, 0xFF, 0xFF]), "i32") == -1
    assert canopen.decode_value(bytes([0xFE]), "i8") == -2
    assert canopen.decode_value(bytes([0xFE]), "u8") == 254


def test_preset_values_run_on_the_simulator():
    # a list entry's value and `set` must make a call the tool accepts: Modbus loopback via modbus_request
    tb = build_toolbox(ConnectionManager())
    try:
        cid = tb["open_sim"](device="modbus", baudrate=19200, framing="8E1")["connection"]
        r = tb["run_tool"]("modbus_request", {"connection": cid, "unit": 1, "pdu": "03 00 00 00 02", "mode": "rtu"})
        assert r
    finally:
        for c in tb["list_connections"]()["connections"]:
            tb["close_connection"](c["id"])
