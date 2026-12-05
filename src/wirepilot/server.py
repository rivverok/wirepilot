"""MCP server (stdio or streamable HTTP) plus the web UI and its JSON API, in one process.

HTTP layout:
  /mcp              MCP streamable HTTP endpoint (Bearer token when a token is set)
  /                 web terminal (static page)
  /api/tools        tool list with descriptions and parameters
  /api/tool/<name>  POST JSON arguments, returns the tool result
"""

from __future__ import annotations

import functools
import hmac
import inspect
import json
import socket
import sys
from pathlib import Path
from typing import Any, Callable

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response

from . import __version__
from .connection import ConnectionManager
from .tools import ToolFailure, build_toolbox

INSTRUCTIONS = """\
WirePilot gives you the physical links of the machine it runs on (a PC or a Raspberry Pi):
serial ports (RS-232/485/422/TTL through USB adapters), CAN, I2C/SPI (Pi), TCP/UDP, plus protocol
stacks (Modbus RTU/ASCII/TCP, CANopen, SCPI, Siemens USS), analysis and troubleshooting routines,
and a library of devices, adapters and hookup guides.

Typical session:
1. hookup_guide(device) if the user names a device: tells them which adapter and wiring to use.
2. list_ports() to find the adapter (it is identified by USB id).
3. open_serial / open_can / open_tcp -> connection id.
4. Unknown settings: modbus_line_scan (Modbus devices), autobaud (devices that talk or answer a probe).
5. Talk: modbus_read/write, canopen_*, scpi_query, transact/send/read for anything else.
6. When something is wrong: analyze_traffic, traffic_log, loopback_test, checksum_identify.

Protocol tools: the core tools are listed directly. Protocol stacks (Rockwell CIP/Logix/PCCC/DF1, Siemens S7, Omron FINS and
Host Link, Mitsubishi MC/FX, Beckhoff ADS, DNP3, IEC 60870-5, BACnet, SNMP, HART, M-Bus, GPIB, OBD-II/UDS/J1939, DeviceNet,
OPC UA and more) are reached with list_toolsets -> describe_tools(toolset) -> run_tool(name, arguments), unless the
server was started with --toolsets, in which case they are listed directly. A library protocol entry's `tools` field
names the tools that apply.

Rules: writes to drives and machinery can move things. Ask the user before modbus_write, canopen_sdo_write,
canopen_nmt start, or sending run commands. Library entries marked verified=false have not been checked on
hardware; tell the user to confirm pinouts against the manual. Close connections you opened when done.
"""


def _mcp_wrap(fn: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except ToolFailure as e:
            raise ToolError(str(e)) from e

    return wrapper


def build_server(manager: ConnectionManager | None = None, toolsets: list[str] | None = None) -> tuple[MCPServer, dict[str, Callable[..., Any]], ConnectionManager]:
    """toolsets: None = core tools plus the catalog (list_toolsets / describe_tools / run_tool reach
    every protocol tool); ["all"] = every tool listed directly; [names] = core plus those groups directly.
    All tools stay callable through run_tool either way."""
    manager = manager or ConnectionManager()
    toolbox = build_toolbox(manager)
    if toolsets is None:
        exposed = set(toolbox.groups["core"])
    elif toolsets == ["all"]:
        exposed = set(toolbox)
    else:
        unknown = set(toolsets) - set(toolbox.groups)
        if unknown:
            raise ValueError(f"unknown toolsets {sorted(unknown)}; available: {sorted(g for g in toolbox.groups if g != 'core')}")
        exposed = set(toolbox.groups["core"]).union(*(toolbox.groups[g] for g in toolsets))
    server = MCPServer(name="wirepilot", version=__version__, instructions=INSTRUCTIONS, log_level="WARNING")
    for name, fn in toolbox.items():
        if name in exposed:
            server.add_tool(_mcp_wrap(fn), name=name)

    @server.prompt()
    def troubleshoot(device: str = "", symptom: str = "") -> str:
        """Step-by-step troubleshooting of a link to an endpoint device."""
        return (
            f"Troubleshoot communication with {device or 'the connected device'}. Symptom: {symptom or 'unknown'}.\n"
            "Work in this order and report what each step showed:\n"
            "1. hookup_guide for the device (if in the library) and confirm wiring, termination, device-side settings with the user.\n"
            "2. list_ports: is the adapter present and identified?\n"
            "3. Open the port at the documented settings and transact/modbus_read once.\n"
            "4. No reply: modbus_line_scan or autobaud; ask the user to swap A/B if still nothing.\n"
            "5. Garbled reply: analyze_traffic for baud/parity hints and echo; check ground and termination.\n"
            "6. Intermittent: run repeated reads, then analyze_traffic for timing and CRC failures.\n"
            "Summarise the root cause and the working settings at the end."
        )

    return server, toolbox, manager


def _tool_schema(fn: Callable[..., Any]) -> dict[str, Any]:
    sig = inspect.signature(fn)
    params = []
    for p in sig.parameters.values():
        params.append({"name": p.name, "type": str(p.annotation).replace("typing.", ""), "default": None if p.default is inspect.Parameter.empty else p.default, "required": p.default is inspect.Parameter.empty})
    return {"doc": inspect.getdoc(fn) or "", "params": params}


def add_web_routes(server: MCPServer, toolbox: dict[str, Callable[..., Any]]) -> None:
    page = (Path(__file__).parent / "web" / "index.html").read_text(encoding="utf-8")

    @server.custom_route("/", methods=["GET"])
    async def index(request: Request) -> Response:
        return HTMLResponse(page)

    @server.custom_route("/api/tools", methods=["GET"])
    async def tools_list(request: Request) -> Response:
        groups = getattr(toolbox, "groups", {"core": list(toolbox)})
        return JSONResponse({"version": __version__, "groups": groups, "tools": {n: _tool_schema(f) for n, f in toolbox.items()}})

    @server.custom_route("/api/tool/{name}", methods=["POST"])
    async def tool_call(request: Request) -> Response:
        name = request.path_params["name"]
        fn = toolbox.get(name)
        if fn is None:
            return JSONResponse({"error": f"unknown tool {name}"}, status_code=404)
        try:
            args = await request.json() if (await request.body()) else {}
        except json.JSONDecodeError:
            return JSONResponse({"error": "body must be JSON"}, status_code=400)
        try:
            result = await run_in_threadpool(functools.partial(fn, **args))
        except ToolFailure as e:
            return JSONResponse({"error": str(e)}, status_code=400)
        except TypeError as e:
            return JSONResponse({"error": f"bad arguments: {e}"}, status_code=400)
        return JSONResponse(json.loads(json.dumps(result, default=str)))

    @server.custom_route("/healthz", methods=["GET"])
    async def health(request: Request) -> Response:
        return JSONResponse({"ok": True, "version": __version__})


class TokenAuth:
    """Requires the token on /mcp and /api/* (Authorization: Bearer <token>, or ?token=). The static page is public."""

    def __init__(self, app: Any, token: str | None):
        self.app = app
        self.token = token

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path = scope.get("path", "")
        headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        refusal = _cross_site_refusal(scope, path, headers)
        if refusal:
            return await _send_json(send, 403, {"error": refusal})
        if not self.token or path in ("/", "/healthz"):
            return await self.app(scope, receive, send)
        supplied = ""
        auth = headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            supplied = auth[7:].strip()
        if not supplied:
            from urllib.parse import parse_qs

            supplied = parse_qs(scope.get("query_string", b"").decode()).get("token", [""])[0]
        if supplied and hmac.compare_digest(supplied, self.token):
            return await self.app(scope, receive, send)
        await _send_json(send, 401, {"error": "missing or wrong token"}, [(b"www-authenticate", b"Bearer")])


async def _send_json(send: Any, status: int, obj: dict, extra_headers: list | None = None) -> None:
    body = json.dumps(obj).encode()
    await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", b"application/json"), *(extra_headers or [])]})
    await send({"type": "http.response.body", "body": body})


def _cross_site_refusal(scope: dict, path: str, headers: dict[str, str]) -> str | None:
    """Stop web pages in the user's browser from driving the API (CSRF and DNS rebinding).

    A page on another site can send a "simple" cross-origin POST without a CORS preflight, so
    /api/* POSTs must be application/json (which forces a preflight this server never approves)
    and, when the browser sends an Origin, it must match the Host the request was sent to.
    """
    if not path.startswith("/api/") or scope.get("method") != "POST":
        return None
    ctype = headers.get("content-type", "").split(";")[0].strip().lower()
    if ctype != "application/json":
        return "POST /api requests must have Content-Type: application/json"
    origin = headers.get("origin")
    if origin and origin != "null":
        from urllib.parse import urlsplit

        if urlsplit(origin).netloc.lower() != headers.get("host", "").lower():
            return "cross-origin request refused"
    elif origin == "null":
        return "cross-origin request refused"
    return None


def local_addresses() -> list[str]:
    addrs = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            addrs.add(info[4][0])
    except OSError:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            addrs.add(s.getsockname()[0])
    except OSError:
        pass
    return sorted(a for a in addrs if not a.startswith("127."))


def build_http_app(host: str = "127.0.0.1", token: str | None = None, web: bool = True, toolsets: list[str] | None = None, extra_routes: Callable[[MCPServer], None] | None = None):
    """The ASGI app: MCP at /mcp, the web terminal and JSON API, behind the token check.
    extra_routes(server) can add custom routes (the desktop app adds /api/app/*)."""
    server, toolbox, manager = build_server(toolsets=toolsets)
    if web:
        add_web_routes(server, toolbox)
    if extra_routes:
        extra_routes(server)
    if host in ("127.0.0.1", "localhost", "::1"):
        security = None  # SDK default: DNS-rebinding protection for localhost
    else:
        security = TransportSecuritySettings(enable_dns_rebinding_protection=False)
    app = server.streamable_http_app(host=host, transport_security=security)
    return TokenAuth(app, token), manager


def run_http(host: str, port: int, token: str | None, web: bool = True, toolsets: list[str] | None = None) -> None:
    import uvicorn

    app, manager = build_http_app(host, token, web, toolsets)
    shown = [host] if host not in ("0.0.0.0", "::") else ["127.0.0.1", *local_addresses()]
    print(f"WirePilot {__version__}", file=sys.stderr)
    for h in shown:
        print(f"  MCP endpoint: http://{h}:{port}/mcp", file=sys.stderr)
        if web:
            print(f"  Web terminal: http://{h}:{port}/" + (f"?token={token}" if token else ""), file=sys.stderr)
    if host not in ("127.0.0.1", "localhost", "::1") and not token:
        print("  WARNING: listening on the network without a token. Anyone on the network can drive the ports. Use --token.", file=sys.stderr)
    try:
        uvicorn.run(app, host=host, port=port, log_level="warning")
    finally:
        manager.close_all()


def run_stdio(toolsets: list[str] | None = None) -> None:
    server, _toolbox, manager = build_server(toolsets=toolsets)
    try:
        server.run("stdio")
    finally:
        manager.close_all()
