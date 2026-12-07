# WirePilot by Arwic (folder arwic_term)

Python package `wirepilot` in `src/wirepilot`. Terminal + protocol stacks + diagnostics + device library + MCP server, for Windows PCs and Raspberry Pi.

## Layout

- `transports/` one class per link type (serial, net, can_bus, sim) behind `Transport`; `buses.py` for I2C/SPI.
- `connection.py` reader thread, traffic log, `read` / `transact` (echo learning lives here), `ConnectionManager`.
- `protocols/` Modbus (client + `ModbusDataStore` used by the simulator), CANopen, SCPI, USS.
- `analysis.py`, `diagnostics.py`, `checksums.py`.
- `library/` YAML knowledge base; loader in `library/__init__.py`. Format in `docs/adding-devices.md`.
- `tools.py` core tools as plain functions (shared by MCP, web API, CLI), plus the catalog tools (`find_tools`, `tool_index`, `describe_tools`, `run_tool`).
- `catalog.py` the AI's table of contents: `ENTRY_TOOLS` (the only tools MCP lists), families (name prefix unless `FAMILY_OF` says otherwise) with one-line summaries, areas, and `find`. A new family needs a `FAMILIES` summary and an `AREAS` entry (tested).
- `recipes.yaml` + `recipes.py` ready-made commands for the web UI and `hookup_guide` (`commands` per device interface, from the register map and the protocol's recipes). `tests/test_recipes.py` checks every tool, argument and protocol named there.
- `presets.yaml` + `presets.py` pick lists for recipe fields (`choices: <list>`): standard objects, parameters and messages per protocol (CANopen objects, OBD PIDs, SCPI, SNMP OIDs, drive parameters...), each entry with a description and optional `set` of other fields. Lists that exist as protocol tables (OBD, UDS, J1939, NMEA 2000, BACnet, DNP3, J1587) are generated from them. Validated with the recipes; every list must be used. Name the source of each list; mark vendor manual families as such.
- `toolsets/<group>.py` protocol tool groups: `register(tool, conn, manager)` adds `@tool` functions. A new module there is picked up automatically. Tool names must be unique and have a docstring (enforced).
- `protocols/recognize_*.py` with `recognize(data) -> list[dict]` are called by `analysis.analyze_bytes`; `protocols/recognize_can.py:describe_frame` names CAN frames in `analyze_can`.
- MCP lists `catalog.ENTRY_TOOLS` only (~7 KB); `--toolsets` adds named areas/families/groups; there is no "all". Everything is reachable through `find_tools` / `tool_index` / `describe_tools` / `run_tool`. Keep the listing small (a test caps it at 12 KB) and keep index answers to one line per tool. Any other MCP server built here should work the same way: a short entry list plus a table of contents, never every tool listed.
- `server.py` MCP server, web routes (`/api/tools` with per-parameter help parsed from docstrings, `/api/recipes`), token middleware. `web/index.html` single-page UI (no build step): Terminal, Devices, Commands, Settings tabs; pages addressable as `#devices/<id>`, `#commands/<recipe id>`, `#commands/tool:<name>`.
- `cli.py` the `wirepilot` command.
- `app/` desktop app: tray icon (pystray), `ServerRunner` (server thread, restart on settings change, `/api/app/*` routes, loopback only), settings JSON, start at login (HKCU Run / XDG autostart, default off), `updater.py` (GitHub releases of `APP_REPO`; Windows exe runs the installer with `/VERYSILENT /RELAUNCH`, the installer restarts the app). Product name and slug come from `APP_NAME` / `APP_SLUG` in `__init__.py`.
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
