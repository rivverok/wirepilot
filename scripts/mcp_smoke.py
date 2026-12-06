"""Connect to a running `wirepilot serve` over MCP and exercise it with the built-in simulator.

  python scripts/mcp_smoke.py http://127.0.0.1:8765/mcp --token TOKEN
  python scripts/mcp_smoke.py http://raspberrypi.local:8765/mcp --token TOKEN

Checks: tool list, open the Modbus simulator, find its settings with modbus_line_scan,
read registers, analyse the traffic, close.
"""

import argparse
import asyncio
import json

from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client


def text(result) -> dict:
    if getattr(result, "structured_content", None):
        return result.structured_content
    return json.loads(result.content[0].text)


async def main(url: str, token: str | None) -> None:
    headers = {"Authorization": f"Bearer {token}"} if token else None
    http = create_mcp_http_client(headers=headers)
    async with http:
        async with Client(streamable_http_client(url, http_client=http)) as client:
            tools = await client.list_tools()
            print(f"{len(tools.tools)} tools listed:", ", ".join(t.name for t in tools.tools))
            idx = text(await client.call_tool("tool_index", {}))
            print("areas:", {a["area"]: a["tools"] for a in idx["areas"]})
            hits = text(await client.call_tool("find_tools", {"query": "read a logix tag"}))
            print("find_tools 'read a logix tag':", [h["name"] for h in hits["tools"]])
            d = text(await client.call_tool("describe_tools", {"names": ["logix_read"]}))
            print("describe logix_read params:", list(d["tools"][0]["parameters"]["properties"]))
            c = text(await client.call_tool("run_tool", {"name": "open_sim", "arguments": {"device": "modbus", "baudrate": 9600, "framing": "8N1"}}))
            cid = c["connection"]
            scan = text(await client.call_tool("run_tool", {"name": "modbus_line_scan", "arguments": {"connection": cid, "bauds": [9600, 19200], "units": [1]}}))
            print("line scan:", scan.get("applied"), f"{scan['tried']} tries")
            regs = text(await client.call_tool("run_tool", {"name": "modbus_read", "arguments": {"connection": cid, "unit": 1, "address": 0, "count": 4}}))
            print("registers:", regs["registers"], regs["frames"])
            an = text(await client.call_tool("run_tool", {"name": "analyze_traffic", "arguments": {"connection": cid}}))
            print("detected:", [d["protocol"] for d in an["rx_analysis"]["detected"]], "response time:", an.get("response_time_ms"))
            err = await client.call_tool("transact", {"connection": "nope", "data": "x"})
            print("error path:", err.is_error, err.content[0].text)
            await client.call_tool("close_connection", {"connection": cid})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--token")
    a = ap.parse_args()
    asyncio.run(main(a.url, a.token))
