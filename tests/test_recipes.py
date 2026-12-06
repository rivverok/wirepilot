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
