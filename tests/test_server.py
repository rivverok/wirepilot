import asyncio
import json

import httpx
import pytest

from wirepilot.server import build_http_app, build_server


def test_mcp_tools_listed_and_callable():
    server, _tb, manager = build_server()
    try:
        tools = {t.name for t in asyncio.run(server.list_tools())}
        for name in ("list_ports", "open_serial", "modbus_read", "hookup_guide", "analyze_traffic", "can_read", "i2c_scan"):
            assert name in tools

        async def go():
            r = await server.call_tool("open_sim", {"device": "modbus", "baudrate": 19200, "framing": "8E1"}, None)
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
            asyncio.run(server.call_tool("read", {"connection": "nope"}, None))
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


def test_catalog_mode_and_run_tool():
    server, tb, manager = build_server()
    try:
        listed = {t.name for t in asyncio.run(server.list_tools())}
        assert {"list_toolsets", "describe_tools", "run_tool", "open_serial"} <= listed
        assert "logix_read" not in listed and "logix_read" in tb
        sets = tb["list_toolsets"]()["toolsets"]
        assert {s["name"] for s in sets} >= {"rockwell", "plc_ethernet", "scada", "serial_plc", "instruments", "can_auto"}
        d = tb["describe_tools"](names=["modbus_read"])["tools"][0]
        assert "unit" in d["parameters"]["properties"]
        cid = tb["run_tool"]("open_sim", {"device": "modbus", "baudrate": 19200, "framing": "8E1"})["connection"]
        assert tb["run_tool"]("modbus_read", {"connection": cid, "unit": 1, "address": 0, "count": 2})["registers"] == [0, 11]
    finally:
        manager.close_all()
    s2, tb2, m2 = build_server(toolsets=["all"])
    try:
        assert len(asyncio.run(s2.list_tools())) == len(tb2)
    finally:
        m2.close_all()
    s3, _tb3, m3 = build_server(toolsets=["rockwell"])
    try:
        names = {t.name for t in asyncio.run(s3.list_tools())}
        assert "logix_read" in names and "s7_read" not in names
    finally:
        m3.close_all()
