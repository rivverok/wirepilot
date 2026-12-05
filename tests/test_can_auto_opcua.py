"""OPC UA tools against a local asyncua server bound to 127.0.0.1 (skipped without asyncua)."""

from __future__ import annotations

import asyncio
import socket
import threading

import pytest

from wirepilot.connection import ConnectionManager
from wirepilot.tools import ToolFailure, build_toolbox

asyncua = pytest.importorskip("asyncua")


@pytest.fixture
def tb():
    m = ConnectionManager()
    yield build_toolbox(m)
    m.close_all()


@pytest.fixture
def ua_server():
    """asyncua server with a Machine object (Speed: Double, Running: Boolean, Count: Int32)."""
    from asyncua import Server, ua

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    url = f"opc.tcp://127.0.0.1:{port}/wirepilot/"
    info: dict = {"url": url}
    ready = threading.Event()
    stop = threading.Event()
    errors: list = []

    async def main():
        server = Server()
        await server.init()
        server.set_endpoint(url)
        server.set_server_name("WirePilot test server")
        server.set_security_policy([ua.SecurityPolicyType.NoSecurity])
        idx = await server.register_namespace("urn:wirepilot:test")
        machine = await server.nodes.objects.add_object(idx, "Machine")
        speed = await machine.add_variable(idx, "Speed", 12.5, ua.VariantType.Double)
        running = await machine.add_variable(idx, "Running", False, ua.VariantType.Boolean)
        count = await machine.add_variable(idx, "Count", 7, ua.VariantType.Int32)
        await machine.add_variable(idx, "Locked", 1.0, ua.VariantType.Double)  # not writable
        for v in (speed, running, count):
            await v.set_writable()
        info.update(machine=machine.nodeid.to_string(), speed=speed.nodeid.to_string(), running=running.nodeid.to_string(), count=count.nodeid.to_string())
        async with server:
            ready.set()
            while not stop.is_set():
                await asyncio.sleep(0.05)

    def runner():
        try:
            asyncio.run(main())
        except Exception as e:  # surface server start problems in the test
            errors.append(e)
            ready.set()

    t = threading.Thread(target=runner, daemon=True)
    t.start()
    assert ready.wait(20), "OPC UA test server did not start"
    if errors:
        raise errors[0]
    yield info
    stop.set()
    t.join(10)


def test_opcua_tools(tb, ua_server):
    url = ua_server["url"]
    eps = tb["opcua_endpoints"](url)["endpoints"]
    assert eps and eps[0]["security_policy"] == "None" and "Anonymous" in eps[0]["user_tokens"]
    s = tb["opcua_connect"](url)
    sid = s["session"]
    assert "urn:wirepilot:test" in s["namespaces"]
    try:
        top = tb["opcua_browse"](sid)
        assert any(ch["browse_name"].endswith("Machine") for ch in top["children"])
        kids = {ch["display_name"]: ch for ch in tb["opcua_browse"](sid, ua_server["machine"])["children"]}
        assert kids["Speed"]["value"] == 12.5 and kids["Speed"]["data_type"] == "Double" and kids["Speed"]["node_class"] == "Variable"
        r = tb["opcua_read"](sid, ua_server["speed"], ["Value", "DataType", "DisplayName", "AccessLevel"])
        assert r["value"] == 12.5 and r["variant_type"] == "Double" and r["DisplayName"] == "Speed" and r["AccessLevel"]["writable"]
        w = tb["opcua_write"](sid, ua_server["speed"], "20.25")  # string converted to the variable's Double
        assert w == {"node_id": ua_server["speed"], "variant_type": "Double", "before": 12.5, "after": 20.25}
        assert tb["opcua_write"](sid, ua_server["running"], True)["after"] is True
        assert tb["opcua_write"](sid, ua_server["count"], 42)["after"] == 42
        locked = next(ch["node_id"] for ch in kids.values() if ch["display_name"] == "Locked")
        with pytest.raises(ToolFailure, match="BadNotWritable|BadUserAccessDenied"):
            tb["opcua_write"](sid, locked, 2.0)
        assert tb["opcua_read"](sid, "ns=2;s=DoesNotExist", ["Value"])["Value"] == "(BadNodeIdUnknown)"
        assert tb["opcua_read"](sid, "i=2259")["value"] == 0  # Server_ServerStatus_State, enum Int32: 0 = Running
        assert [x["session"] for x in tb["opcua_sessions"]()["sessions"]] == [sid]
        # one-shot call with the URL instead of a session id
        assert tb["opcua_read"](url, ua_server["count"])["value"] == 42
    finally:
        assert tb["opcua_disconnect"](sid) == {"closed": sid}
    with pytest.raises(ToolFailure, match="no OPC UA session"):
        tb["opcua_read"](sid, ua_server["speed"])
    with pytest.raises(ToolFailure, match="OPC UA"):
        tb["opcua_connect"]("opc.tcp://127.0.0.1:1/", timeout=2)
