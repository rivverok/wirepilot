# WirePilot by Arwic (folder arwic_term)

Python package `wirepilot` in `src/wirepilot`. Terminal + protocol stacks + diagnostics + device library + MCP server, for Windows PCs and Raspberry Pi.

## Layout

- `transports/` one class per link type (serial, net, can_bus, sim) behind `Transport`; `buses.py` for I2C/SPI.
- `connection.py` reader thread, traffic log, `read` / `transact` (echo learning lives here), `ConnectionManager`.
- `protocols/` Modbus (client + `ModbusDataStore` used by the simulator), CANopen, SCPI, USS.
- `analysis.py`, `diagnostics.py`, `checksums.py`.
- `library/` YAML knowledge base; loader in `library/__init__.py`. Format in `docs/adding-devices.md`.
- `tools.py` core tools as plain functions (shared by MCP, web API, CLI), plus the catalog tools (`list_toolsets`, `describe_tools`, `run_tool`).
- `toolsets/<group>.py` protocol tool groups: `register(tool, conn, manager)` adds `@tool` functions. A new module there is picked up automatically. Tool names must be unique and have a docstring (enforced).
- `protocols/recognize_*.py` with `recognize(data) -> list[dict]` are called by `analysis.analyze_bytes`; `protocols/recognize_can.py:describe_frame` names CAN frames in `analyze_can`.
- MCP lists core tools only unless `--toolsets` is given; everything stays reachable through `run_tool`. Keep it that way: all tools listed is ~230 KB of schema.
- `server.py` MCP server, web routes, token middleware. `web/index.html` single-page UI (no build step).
- `cli.py` the `wirepilot` command.
- `app/` desktop app: tray icon (pystray), `ServerRunner` (server thread, restart on settings change, `/api/app/*` routes, loopback only), settings JSON, start at login (HKCU Run / XDG autostart, default off). Product name and slug come from `APP_NAME` / `APP_SLUG` in `__init__.py`.
- `packaging/` release builds: `build.ps1` (all files into dist/), `windows/` PyInstaller spec (GUI exe + CLI exe) and Inno Setup per-user installer, `raspberry-pi/build_deb.py` (.deb with a systemd service, written without dpkg).

## Rules

- Tools raise `ToolFailure` (or the expected exception types listed in `tools.EXPECTED`) for anticipated errors so the message reaches the AI; anything else shows up as a bare "Error executing tool".
- After changing protocol YAML: `python scripts/gen_protocol_map.py`, then re-render `docs/img/protocol-map.png` (Edge headless, size printed by the script).
- Library entries: `verified: true` only when confirmed on real hardware. Do not invent pinouts or parameter numbers without saying they are unverified.
- Never bind the server to the network without a token.
- POST /api/* must be `application/json` and same-origin (CSRF guard in `server.py`); keep it when adding routes.
- Write files as UTF-8 with LF line endings (on Windows, Python's default `open()` is cp1252: pass `encoding="utf-8", newline="\n"`).

## Checks

```
.venv\Scripts\python -m pytest -q
.venv\Scripts\wirepilot serve            # then: python scripts/mcp_smoke.py http://127.0.0.1:8765/mcp
```

The mcp SDK is 2.x (`mcp.server.mcpserver.MCPServer`, not FastMCP).
