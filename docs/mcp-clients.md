# Connecting MCP clients

With the desktop app, the Settings page shows these lines with your port and token filled in, with copy buttons. On a Pi installed from the `.deb`, the install prints them.

| Client | Same machine (stdio) | Pi or another machine (HTTP) |
|---|---|---|
| Claude Code | `claude mcp add wirepilot -- wirepilot mcp` | `claude mcp add --transport http wirepilot http://<host>:8765/mcp --header "Authorization: Bearer <token>"` |
| Claude Desktop | `claude_desktop_config.json`: `{"mcpServers": {"wirepilot": {"command": "wirepilot", "args": ["mcp"]}}}` | bridge through stdio with `npx mcp-remote http://<host>:8765/mcp --header "Authorization: Bearer <token>"` |
| Any MCP client | command `wirepilot mcp` | streamable HTTP URL `http://<host>:8765/mcp`, header `Authorization: Bearer <token>` |

If `wirepilot` is not on the PATH, use the full path to the venv's `wirepilot` (`.venv\Scripts\wirepilot.exe` on Windows, `wirepilot-cli.exe` in the desktop app's install folder, `/opt/wirepilot/venv/bin/wirepilot` on the Pi).

## Which tools the AI sees

The AI is shown 14 entry tools, about 7 KB of definitions. The other 256 tools are reached through a table of contents, so a tool's definition enters the AI's context only when the AI needs that tool.

![Tool lookup](img/tool-lookup.png)

| Block | What it is |
|---|---|
| Entry tools | Listed at session start: `list_ports`, `list_connections`, `open_serial`, `open_tcp`, `open_udp`, `open_can`, `close_connection`, `transact`, `library_search`, `hookup_guide`, and the four catalog tools |
| `find_tools(query)` | Searches names, families and descriptions for what the user wants to do; returns about 8 tools, one line each |
| `tool_index()` | 13 areas (basics, troubleshooting, modbus, can, vehicles, rockwell, plcs, drives, scada, building_it, instruments, consoles_files, boards) with their family names |
| `tool_index(area or family)` | That area's or family's tools, one line each |
| `describe_tools([names])` | Full description and JSON schema of only the named tools (up to 10) |
| `run_tool(name, arguments)` | Calls any tool |
| `hookup_guide(device)` | Wiring and settings for a library device, plus `commands`: tool calls with the device's defaults filled in |

Measured sizes: listing 7.3 KB; `tool_index()` 2.2 KB; `tool_index("obd")` 1.0 KB; `tool_index("vehicles")` 4.3 KB; a `find_tools` answer about 1.3 KB.

| Start option | Listed to the AI |
|---|---|
| (default) | the 14 entry tools |
| `--toolsets vehicles,modbus` | entry tools plus the named areas, families (`obd`, `s7`...) or toolset groups (`rockwell`...) |

The same option works for `wirepilot mcp`, or set `WIREPILOT_TOOLSETS`. There is no option to list every tool: that would be about 200 KB of definitions in every session.

## Smoke test

With a server running:

```
python scripts/mcp_smoke.py http://<host>:8765/mcp --token <token>
```

It lists the tools, opens the Modbus simulator, finds its line settings with `modbus_line_scan`, reads registers, analyses the traffic and checks that errors come back as readable messages.

## What the AI is told

The server sends instructions with the typical order of work (hookup guide, list ports, open, scan, talk, analyse) and asks the AI to confirm with the user before writes that can move machinery (`modbus_write`, `canopen_sdo_write`, `canopen_nmt start`, run commands). The `troubleshoot` prompt gives a step-by-step procedure for a link that does not work.
