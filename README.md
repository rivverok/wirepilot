# WirePilot

By Arwic.

A communications terminal for talking to endpoint devices (drives, PLCs, meters, instruments, anything with a serial port, a CAN bus or an Ethernet port), with the protocol stacks, troubleshooting routines and a device library built in, and an MCP server so an AI can drive the link.

It runs on a Windows PC or on a Raspberry Pi. On a Pi it sits next to the machine with the USB adapters plugged in, and the AI on your PC reaches it over the network.

![Architecture](docs/img/architecture.png)

| Block | What it does |
|---|---|
| MCP server | Gives an AI client every tool: over stdio (same PC) or streamable HTTP at `/mcp` with a token (Pi on the network). Lists 14 entry tools (7 KB); the AI finds the rest through a table of contents (`find_tools`, `tool_index`). |
| Web UI + JSON API | Browser page at `/`: terminal with live traffic, a Devices tab (wiring, settings, connect, ready-made commands per device), a Commands tab (over 100 ready-made commands by task, plus every tool with per-parameter help). Every tool is also at `/api/tool/<name>`. |
| Toolbox | 270 tools, one implementation shared by MCP, the web UI and the CLI: 52 core tools plus six protocol toolsets. Ready-made commands in `recipes.yaml` sit on top of them, with searchable lists of standard objects, parameters and messages per protocol in `presets.yaml`. |
| Protocol stacks | Over 40 protocols on serial, CAN, TCP and UDP: Rockwell CIP/EtherNet/IP, Logix tags, PCCC and DF1; Siemens S7; Omron FINS and Host Link; Mitsubishi MC/SLMP and FX; Beckhoff ADS; Modbus; DNP3; IEC 60870-5; BACnet; SNMP; HART; M-Bus; GPIB; OBD-II/UDS/J1939; DeviceNet; CANopen; NMEA 2000; OPC UA. See [docs/protocols.md](docs/protocols.md). |
| Diagnostics | Port listing with adapter identification by USB id, autobaud, Modbus line scan (baud x framing x unit), unit and node scans, loopback test, industrial TCP port probe, EtherNet/IP discovery. |
| Analysis | Recognises Modbus RTU/ASCII, NMEA, USS and text in captured traffic; measures response times; detects RS-485 echo; explains likely line faults (baud, parity, polarity); identifies unknown checksums. |
| Connection manager | One reader thread per link, timestamped traffic log, receive buffer, captures saved as JSON Lines. |
| Transports | Serial (any USB adapter, Pi UART, `loop://`, `socket://`, `rfc2217://`), TCP, UDP, CAN via python-can (SocketCAN, PCAN, candleLight, slcan, Kvaser), I2C and SPI on the Pi, simulators. |
| Library | One YAML file per device, adapter and protocol: pinouts, line settings, device parameters, register maps, first steps, troubleshooting, suggested adapters. Grows with every device connected. |

![Web terminal](docs/img/web-terminal.png)

## Install

Downloads are on the [releases page](https://github.com/rivverok/wirepilot/releases).

| File | For |
|---|---|
| `wirepilot-setup-<version>.exe` | Windows 10/11 desktop app |
| `wirepilot_<version>_all.deb` | Raspberry Pi OS (Bookworm or later) and other Debian/Ubuntu systems: runs as a service |
| `wirepilot-<version>-py3-none-any.whl` | `pip install` on any system with Python 3.10+ |

**Windows desktop app:** run `wirepilot-setup-<version>.exe`. It installs for the current user (no admin rights) and puts the app in the Start menu. The app sits in the tray, runs the MCP server and the web terminal, and opens the terminal in the browser.

![Settings page](docs/img/app-settings.png)

| Desktop app | Does |
|---|---|
| Tray icon | Open terminal, Settings and AI connection, allow other computers, start with Windows, check for updates, quit |
| Settings page | Port; allow other computers to connect (a token is then required); what the AI is shown and how big it is; start with Windows (off by default); copy-paste setup lines for Claude Code and Claude Desktop |
| Start with Windows | Off unless you turn it on, in the installer or in the app. Starts in the tray without opening the browser |
| Updates | On by default: checks the GitHub releases every 3 hours, installs a new version silently and restarts; waits while a connection is open. Tray: Check for updates. Settings: switch, Check now, Update now. The Raspberry Pi service does not update itself yet |
| Settings file | `%APPDATA%\wirepilot\settings.json`, log in `app.log` next to it |

The Settings page only answers to requests from the same computer, even when other computers may use MCP.

**Python (Windows, Linux, Raspberry Pi):** Python 3.10 or later.

```
pip install -e ".[all]"        # serial + CAN + I2C (Linux) + OPC UA + tray app
wirepilot app                     # the desktop app, or:
wirepilot serve                   # the server only
```

Build all release files yourself on Windows: `powershell -ExecutionPolicy Bypass -File packaging\build.ps1` (PyInstaller, Inno Setup 6 for the installer; the `.deb` is written by `packaging/raspberry-pi/build_deb.py`).

**Raspberry Pi:** `sudo apt install ./wirepilot_<version>_all.deb`. It installs a service with a token and prints the MCP address and the `claude mcp add` line. See [docs/raspberry-pi.md](docs/raspberry-pi.md).

## Use

| Command | Does |
|---|---|
| `wirepilot app` | the desktop app: tray icon, server, Settings page |
| `wirepilot serve` | MCP over HTTP plus the web terminal on http://127.0.0.1:8765/ |
| `wirepilot serve --host 0.0.0.0 --token SECRET` | the same, reachable from the network (Pi) |
| `wirepilot mcp` | MCP over stdio for a local AI client |
| `wirepilot ports` | list ports, identify adapters |
| `wirepilot term COM3 -b 9600` | interactive terminal (`:hex 01 03`, `:baud 19200`, `:analyze`, `:quit`) |
| `wirepilot hookup allen-bradley-powerflex-525` | how to connect a device (add `--pi` for the Pi) |
| `wirepilot devices siemens` | search the library |
| `wirepilot scan-modbus COM3` | find baud, framing and unit id of a Modbus device |
| `wirepilot autobaud COM3` | guess the baud rate of a device that talks |
| `wirepilot probe 192.168.1.20` | which industrial services a host offers |
| `wirepilot checksum "01 03 00 00 00 0a c5 cd" --identify` | which CRC a frame uses |

No hardware yet? Every tool works against the simulator: `wirepilot term sim:scpi`, or `open_sim` from the web UI or an AI (the Modbus simulator only answers at 19200 8E1, so the line scan has something to find).

## Connect an AI

Claude Code, same PC:

```
claude mcp add wirepilot -- wirepilot mcp
```

Claude Code, Pi on the network:

```
claude mcp add --transport http wirepilot http://raspberrypi.local:8765/mcp --header "Authorization: Bearer SECRET"
```

More clients and a smoke test in [docs/mcp-clients.md](docs/mcp-clients.md).

## Tools

The MCP server lists 14 entry tools (about 7 KB of definitions). The AI reaches the other 256 through a table of contents, loading the parameters of a tool only when it needs that tool:

| Step | Call | Returns |
|---|---|---|
| Search | `find_tools("read engine fault codes")` | about 8 matching tools, one line each (about 1.3 KB) |
| Browse | `tool_index()`, then `tool_index("vehicles")` or `tool_index("obd")` | 13 areas (2 KB); one area's or family's tools, one line each (1-7 KB) |
| Load | `describe_tools(["j1939_read_dm1"])` | parameters of only the named tools |
| Call | `run_tool("j1939_read_dm1", {...})` | the result |

`hookup_guide(device)` also returns ready-made commands for the device (tool and arguments). Listing every tool directly is not offered: it would put about 200 KB of definitions into every session. `wirepilot serve --toolsets vehicles,modbus` lists named areas, families or groups in addition to the entry tools. Details and a diagram in [docs/mcp-clients.md](docs/mcp-clients.md).

## Web page

| Tab | Use |
|---|---|
| Terminal | Ports, a guided form to open serial/TCP/UDP/CAN connections (baud and framing explained, CAN adapter and bitrate presets, TCP port presets), live traffic, send bar, and the ready-made commands that work on the selected connection |
| Devices | Search the library; a device's page shows what adapter to use, the wiring, what to set on the device, a Connect form filled in with its defaults, and commands for it (one per register in its register map, plus its protocol's commands) |
| Commands | Over 100 ready-made commands grouped by task (find what is connected, serial line, Modbus, CAN, vehicles, Rockwell, other PLCs, drives, building/IT, SCADA, instruments, offline decoding). Each explains itself, asks only for what it needs, and opens a suitable connection if none is open. "Every tool (advanced)" has all 270 tools with per-parameter help |
| Settings | Desktop app only: see the table above |

![Devices tab](docs/img/web-devices.png)

![Commands tab](docs/img/web-commands.png)


| Group | Tools |
|---|---|
| Discovery and library | `list_ports`, `list_connections`, `library_search`, `library_get`, `hookup_guide` |
| Connections | `open_serial`, `open_tcp`, `open_udp`, `open_can`, `open_sim`, `close_connection`, `configure_serial`, `control_lines` |
| Raw I/O | `send`, `read`, `transact`, `traffic_log`, `note`, `save_capture`, `can_send`, `can_read` |
| Analysis | `analyze_traffic`, `analyze_data`, `analyze_can`, `checksum_compute`, `checksum_identify`, `decode_registers` |
| Diagnostics | `autobaud`, `loopback_test`, `modbus_line_scan`, `modbus_scan_units`, `tcp_probe`, `enip_discover` |
| Modbus | `modbus_read`, `modbus_write`, `modbus_request`, `modbus_device_id` |
| CANopen | `canopen_scan`, `canopen_identify`, `canopen_sdo_read`, `canopen_sdo_write`, `canopen_nmt` |
| SCPI, USS | `scpi_query`, `uss_transact` |
| Pi buses | `i2c_scan`, `i2c_read`, `i2c_write`, `spi_transfer` |
| Catalog | `find_tools`, `tool_index`, `describe_tools`, `run_tool` |

| Toolset | Tools | Covers |
|---|---|---|
| `rockwell` | 22 | EtherNet/IP, CIP, Logix tags, PCCC, DF1, PowerFlex parameters |
| `plc_ethernet` | 26 | Siemens S7, Omron FINS, Mitsubishi MC/SLMP, Beckhoff ADS, `plc_identify` |
| `scada` | 47 | DNP3, IEC 60870-5-104/101/103, BACnet/IP and MS/TP, SNMP, KNXnet/IP |
| `serial_plc` | 32 | Omron Host Link, Mitsubishi FX port / computer link / inverter, Siemens 3964R/RK512 and PPI, Danfoss FC, J1708 |
| `instruments` | 40 | HART, GPIB (Prologix), XMODEM/YMODEM, DMX512, SDI-12, LIN, IEC 62056-21, M-Bus, Telnet |
| `can_auto` | 51 | ISO-TP, OBD-II, UDS, J1939, NMEA 2000, DeviceNet, CANopen PDO/LSS, ELM327, OPC UA |

## Growing the library

Every device you connect should leave a file behind: `src/wirepilot/library/devices/<vendor>-<model>.yaml` with the port, pinout, settings, register map and what went wrong on the way. Adapters and protocols work the same way. See [docs/adding-devices.md](docs/adding-devices.md). Entries carry `verified: true` only once they have worked on real hardware; the seed entries are marked `verified: false` and say so in every hookup guide.

## Status

| Area | State |
|---|---|
| Serial, TCP, UDP, simulator | working, tested on Windows |
| Desktop app and installer | built and tested on Windows 11 (install, settings, start with Windows on/off, uninstall) |
| CAN (python-can) | working with the virtual bus in tests; real adapters not yet tried |
| I2C, SPI | written for the Pi, not yet run on one |
| Pi package (.deb) | installed and tested on Ubuntu 22.04 (service, token, MCP, purge); not yet on a Pi |
| Protocol stacks | 43 implemented, 7 partial; 218 tests pass against simulated devices and published example frames; none yet run against real equipment |
| Planned | PROFINET DCP, EtherCAT, HART-IP, MQTT, HTTP, SSH, GE SRTP, 1-Wire, PMBus, I2S, I2C from Windows, bus sniffing with two adapters; hardware-bound fieldbuses later. Plan in [docs/protocols.md](docs/protocols.md) |

## Development

```
pip install -e ".[dev]"
pytest
python scripts/mcp_smoke.py http://127.0.0.1:8765/mcp --token SECRET   # against a running server
```

Made by Arwic. License: MIT.
