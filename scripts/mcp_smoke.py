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
            print(f"{len(tools.tools)} tools listed")
            sets = text(await client.call_tool("list_toolsets", {}))
            print("toolsets:", {t["name"]: len(t["tools"]) for t in sets["toolsets"]})
            d = text(await client.call_tool("describe_tools", {"names": ["logix_read"]}))
            print("describe logix_read params:", list(d["tools"][0]["parameters"]["properties"]))
            c = text(await client.call_tool("open_sim", {"device": "modbus", "baudrate": 9600, "framing": "8N1"}))
            cid = c["connection"]
            scan = text(await client.call_tool("modbus_line_scan", {"connection": cid, "bauds": [9600, 19200], "units": [1]}))
            print("line scan:", scan.get("applied"), f"{scan['tried']} tries")
            regs = text(await client.call_tool("run_tool", {"name": "modbus_read", "arguments": {"connection": cid, "unit": 1, "address": 0, "count": 4}}))
            print("registers:", regs["registers"], regs["frames"])
            an = text(await client.call_tool("analyze_traffic", {"connection": cid}))
            print("detected:", [d["protocol"] for d in an["rx_analysis"]["detected"]], "response time:", an.get("response_time_ms"))
            err = await client.call_tool("read", {"connection": "nope"})
            print("error path:", err.is_error, err.content[0].text)
            await client.call_tool("close_connection", {"connection": cid})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--token")
    a = ap.parse_args()
    asyncio.run(main(a.url, a.token))
