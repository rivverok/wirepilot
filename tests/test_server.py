import asyncio
import json

import httpx
import pytest

from wirepilot.catalog import ENTRY_TOOLS, FAMILIES, area_of_family, family_of
from wirepilot.connection import ConnectionManager
from wirepilot.server import build_http_app, build_server, listing_size
from wirepilot.tools import ToolFailure, build_toolbox


def test_mcp_tools_listed_and_callable():
    server, _tb, manager = build_server()
    try:
        tools = {t.name for t in asyncio.run(server.list_tools())}
        for name in ("list_ports", "open_serial", "hookup_guide", "find_tools", "run_tool"):
            assert name in tools

        async def go():
            r = await server.call_tool("run_tool", {"name": "open_sim", "arguments": {"device": "modbus", "baudrate": 19200, "framing": "8E1"}}, None)
            return r

        res = asyncio.run(go())
        assert "sim1" in json.dumps(res, default=str)
    finally:
        manager.close_all()


def test_mcp_tool_error_message_reaches_client():
    server, _tb, manager = build_server()
    try:
        from mcp.server.mcpserver.exceptions import ToolError

        with pytest.raises(ToolError, match="no connection"):
            asyncio.run(server.call_tool("transact", {"connection": "nope", "data": "x"}, None))
        with pytest.raises(ToolError, match="no connection"):
            asyncio.run(server.call_tool("run_tool", {"name": "read", "arguments": {"connection": "nope"}}, None))
    finally:
        manager.close_all()


def test_http_api_and_token():
    app, manager = build_http_app("0.0.0.0", token="s3cret")

    async def go():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            assert (await client.get("/")).status_code == 200
            assert (await client.get("/api/tools")).status_code == 401
            h = {"Authorization": "Bearer s3cret"}
            r = await client.get("/api/tools", headers=h)
            assert "modbus_read" in r.json()["tools"]
            r = await client.post("/api/tool/open_sim", json={"device": "scpi", "baudrate": 19200}, headers=h)
            cid = r.json()["connection"]
            r = await client.post("/api/tool/scpi_query", json={"connection": cid, "command": "*IDN?"}, headers=h)
            assert r.json()["reply"].startswith("ARWIC")
            r = await client.post("/api/tool/read", json={"connection": "bogus"}, headers=h)
            assert r.status_code == 400 and "no connection" in r.json()["error"]
            r = await client.get("/api/tools?token=s3cret")
            assert r.status_code == 200

    try:
        asyncio.run(go())
    finally:
        manager.close_all()


def test_entry_listing_and_catalog():
    server, tb, manager = build_server()
    try:
        listed = {t.name for t in asyncio.run(server.list_tools())}
        assert listed == set(ENTRY_TOOLS)
        size = listing_size(server)
        assert size["bytes"] < 12000, size  # the whole point: keep the AI's context small
        assert "logix_read" in tb and "modbus_read" not in listed
        idx = tb["tool_index"]()
        assert len(json.dumps(idx)) < 4000 and {a["area"] for a in idx["areas"]} >= {"vehicles", "rockwell", "modbus"}
        obd = tb["tool_index"]("obd")["families"][0]
        assert "obd_read_dtcs" in obd["tools"] and len(json.dumps(obd)) < 2500
        assert "j1939_read_dm1" in tb["tool_index"]("vehicles")["families"][2]["tools"]
        with pytest.raises(ToolFailure):
            tb["tool_index"]("nonsense")
        d = tb["describe_tools"](["modbus_read"])["tools"][0]
        assert "unit" in d["parameters"]["properties"]
        with pytest.raises(ToolFailure, match="similar"):
            tb["describe_tools"](["modbus_reed"])
        cid = tb["run_tool"]("open_sim", {"device": "modbus", "baudrate": 19200, "framing": "8E1"})["connection"]
        assert tb["run_tool"]("modbus_read", {"connection": cid, "unit": 1, "address": 0, "count": 2})["registers"] == [0, 11]
    finally:
        manager.close_all()
    s3, _tb3, m3 = build_server(toolsets=["rockwell", "obd"])
    try:
        names = {t.name for t in asyncio.run(s3.list_tools())}
        assert "logix_read" in names and "obd_read" in names and "s7_read" not in names
    finally:
        m3.close_all()
    with pytest.raises(ValueError, match="not offered"):
        build_server(toolsets=["all"])


@pytest.mark.parametrize("query,expected", [
    ("read engine fault codes", "j1939_read_dm1"),
    ("find modbus baud rate", "modbus_line_scan"),
    ("read a logix tag", "logix_read"),
    ("what is on this CAN bus", "analyze_can"),
    ("identify siemens plc", "s7_identify"),
    ("clear car trouble codes", "obd_clear_dtcs"),
    ("test my cable", "loopback_test"),
    ("powerflex parameter", "drive_param_read"),
])
def test_find_tools(query, expected):
    tb = build_toolbox(ConnectionManager())
    hits = [h["name"] for h in tb["find_tools"](query)["tools"]]
    assert expected in hits[:5], hits


def test_every_tool_is_in_the_index():
    tb = build_toolbox(ConnectionManager())
    fam_area = area_of_family()
    for name in tb:
        assert family_of(name) in FAMILIES, f"{name}: family {family_of(name)!r} has no summary in catalog.FAMILIES"
        assert family_of(name) in fam_area, f"{name}: family {family_of(name)!r} is in no area"
    assert set(ENTRY_TOOLS) <= set(tb)


def test_api_tools_has_param_help():
    from wirepilot.server import _tool_schema

    tb = build_toolbox(ConnectionManager())
    fc = next(p for p in _tool_schema(tb["modbus_read"])["params"] if p["name"] == "fc")
    assert fc["help"].startswith("3 holding registers")
