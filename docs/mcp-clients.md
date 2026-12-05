# Connecting MCP clients

With the desktop app, the Settings page shows these lines with your port and token filled in, with copy buttons. On a Pi installed from the `.deb`, the install prints them.

| Client | Same machine (stdio) | Pi or another machine (HTTP) |
|---|---|---|
| Claude Code | `claude mcp add wirepilot -- wirepilot mcp` | `claude mcp add --transport http wirepilot http://<host>:8765/mcp --header "Authorization: Bearer <token>"` |
| Claude Desktop | `claude_desktop_config.json`: `{"mcpServers": {"wirepilot": {"command": "wirepilot", "args": ["mcp"]}}}` | bridge through stdio with `npx mcp-remote http://<host>:8765/mcp --header "Authorization: Bearer <token>"` |
| Any MCP client | command `wirepilot mcp` | streamable HTTP URL `http://<host>:8765/mcp`, header `Authorization: Bearer <token>` |

If `wirepilot` is not on the PATH, use the full path to the venv's `wirepilot` (`.venv\Scripts\wirepilot.exe` on Windows, `wirepilot-cli.exe` in the desktop app's install folder, `/opt/wirepilot/venv/bin/wirepilot` on the Pi).

## Which tools the AI sees

| Start option | Listed to the AI |
|---|---|
| (default) | 51 core tools including `list_toolsets`, `describe_tools`, `run_tool`, which reach every protocol tool |
| `--toolsets rockwell,plc_ethernet` | core tools plus those groups |
| `--toolsets all` | all 269 tools (about 230 KB of definitions) |

The same option works for `wirepilot mcp`, or set `WIREPILOT_TOOLSETS`. For a session about one kind of equipment, listing its group directly saves the AI a step. Example: `claude mcp add wirepilot -- wirepilot mcp --toolsets rockwell`.

## Smoke test

With a server running:

```
python scripts/mcp_smoke.py http://<host>:8765/mcp --token <token>
```

It lists the tools, opens the Modbus simulator, finds its line settings with `modbus_line_scan`, reads registers, analyses the traffic and checks that errors come back as readable messages.

## What the AI is told

The server sends instructions with the typical order of work (hookup guide, list ports, open, scan, talk, analyse) and asks the AI to confirm with the user before writes that can move machinery (`modbus_write`, `canopen_sdo_write`, `canopen_nmt start`, run commands). The `troubleshoot` prompt gives a step-by-step procedure for a link that does not work.
