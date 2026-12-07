# Protocols: what is supported and the plan for the rest

Every protocol that runs over a link this tool already drives (serial through a USB converter, CAN, TCP, UDP, I2C/SPI on the Pi) is implemented here in Python. The bytes go through the same connection, traffic log and analysis as everything else, so a capture of a CIP or DNP3 session can be read back and analysed like a Modbus one. Protocols that need raw Ethernet access or dedicated interface hardware are planned in phases, or are covered through the gateway or PLC that sits in front of them.

![Protocol map](img/protocol-map.png)

The map is generated from the library (`python scripts/gen_protocol_map.py`), so it always matches the `status` field of each protocol entry. The full table with the tools for each protocol is in [protocol-table.md](protocol-table.md).

| Colour | Meaning |
|---|---|
| Green | Implemented and tested against simulated devices and published example frames. Not yet tried on real hardware unless the library entry says `verified: true`. |
| Amber | Partly implemented: listen/decode only, read-only, or framing without a full client. The entry says what is missing. |
| Blue | Planned: needs raw Ethernet access, an optional library, or work not done yet. |
| Grey | Information only: needs interface hardware the tool cannot replace, or is reached through a gateway with another protocol. |

## Implemented now

| Family | Protocols | Toolset |
|---|---|---|
| Rockwell / Allen-Bradley | EtherNet/IP encapsulation and discovery, CIP (routing, Get/Set Attribute, Multiple Service Packet, Forward Open class 3), Logix tags (read/write, fragmented, tag list, program tags), PCCC for MicroLogix/SLC/PLC-5 over EtherNet/IP and DF1, DF1 full and half duplex, PowerFlex parameters (Parameter object 0x0F, DPI 0x93) | `rockwell` |
| Ethernet PLCs | Siemens S7comm (S7-300/400/1200/1500, LOGO!, SZL identity), Omron FINS UDP/TCP, Mitsubishi MC protocol / SLMP 3E and 1E, Beckhoff ADS, combined `plc_identify` | `plc_ethernet` |
| Utility, building, IT | DNP3 (TCP and serial), IEC 60870-5-104, -101, -103 (interrogation), BACnet/IP, BACnet MS/TP listener, SNMP v1/v2c, KNXnet/IP discovery | `scada` |
| Legacy serial PLCs and drives | Omron Host Link (C-mode, FINS over Host Link), Mitsubishi FX programming port and computer link, Mitsubishi inverter protocol, Siemens 3964R/RK512, Siemens PPI (read), Danfoss FC, J1708/J1587 | `serial_plc` |
| Instruments, meters, utilities | HART (via HART modem), GPIB via Prologix/AR488, XMODEM/YMODEM, DMX512, SDI-12, LIN, IEC 62056-21 meter readout, M-Bus, Telnet | `instruments` |
| CAN, automotive, OPC UA | ISO-TP, OBD-II, UDS, J1939 (transport, DM1, address claim), NMEA 2000, DeviceNet (explicit messaging, identity, scan), CANopen PDO maps and LSS, ELM327, OPC UA client (optional `asyncua`) | `can_auto` |
| Core (from the first version) | Modbus RTU/ASCII/TCP, CANopen SDO/NMT, SCPI, Siemens USS framing, NMEA 0183 recognition | core |

270 tools in total: 52 core tools and 218 in the six protocol toolsets.

## How an AI reaches them

The MCP server lists 14 entry tools. Everything else is found through a table of contents (see [mcp-clients.md](mcp-clients.md)):

| Tool | Use |
|---|---|
| `find_tools(query)` | the tools matching what you want to do, one line each |
| `tool_index(area or family)` | areas, or one area's / family's tools, one line each |
| `describe_tools([names])` | full description and JSON parameter schema of only those tools |
| `run_tool(name, arguments)` | call any tool |

Areas and families are defined in `src/wirepilot/catalog.py`; a new tool's family is its name prefix, and a test fails if that family has no summary or area. The web page has every tool under Commands, "Every tool (advanced)", and over 120 ready-made commands (`src/wirepilot/recipes.yaml`) on top, whose fields offer searchable lists of the standard objects, parameters and messages of each protocol (`src/wirepilot/presets.yaml`). The `tools` field of each library protocol entry names the tools that apply, and `hookup_guide` returns ready-made commands for the device's protocol.

## Plan for the rest

| Phase | Work | Needs |
|---|---|---|
| 2: software only | PROFINET DCP discovery, naming and I&M read; EtherCAT slave scan and CoE SDO (pysoem); POWERLINK frame decoding | Raw Ethernet: Linux/Pi as root or with CAP_NET_RAW; Windows with Npcap |
| 2 | HART-IP (reuses the HART layer); MQTT and Sparkplug B client; HTTP/REST device API tool limited to the device subnet; SSH consoles | Optional libraries (paho-mqtt, paramiko) |
| 2 | GE SRTP, once its frame layout is confirmed against a capture | A Wireshark capture or a PLC |
| 2 | 1-Wire (Pi w1 overlay, DS2480B serial bridge), PMBus decoding over I2C, I2S capture on the Pi, I2C/SPI from Windows via FT232H or MCP2221 | Pi or USB bridge |
| 2 | IO-Link master IoT JSON APIs (ifm, Balluff, SICK); BACnet segmentation and COV; SNMPv3; DNP3 Secure Authentication; IEC 101 balanced mode; UDT template decoding for Logix; MS/TP master node | Software |
| 2 | Passive two-adapter sniffing of a running serial bus; Modbus slave/simulator on a real port | Two USB adapters |
| 3: interface hardware | PROFIBUS DP/PA (USB PROFIBUS master), DH+/Remote I/O (1784-U2DHP), DH-485 token passing, Modbus Plus, FOUNDATION Fieldbus H1, AS-i, KNX TP, LonWorks, CC-Link, FlexRay/SENT/PSI5, Siemens MPI | The adapter; until then, go through the PLC or gateway in front of the network (for example PCCC through a 1756-DHRIO, SLMP to a Mitsubishi PLC, Modbus TCP or EtherNet/IP to an AS-i or IO-Link gateway) |
| Not planned | Producing CIP Safety connections | By design: a diagnostic tool must not originate safety traffic |

## Confidence

All six groups were tested against simulated devices written from the same reading of the specifications, and against byte sequences published in manuals, standards and open-source test suites. The published references include:

- RegisterSession, Unconnected Send and the Logix Read Tag example
- snap7 COTP and S7 telegrams
- opendnp3 link frames
- IEC 104 interrogation frames
- BACnet Annex G CRCs
- M-Bus documentation telegrams
- the LIN and SDI-12 checksum examples
- the Danfoss PKE examples
- libnodave PPI frames
- J1939 EEC1

A matching simulator shows the code is consistent, not that a real device agrees. The details each group could not confirm against a reference are marked in code comments. The main ones:

| Area | Not yet confirmed |
|---|---|
| Rockwell | PLC-5 typed command layout, DF1 half-duplex slave reply layout, DPI attribute numbers |
| Siemens | some SZL record offsets |
| Mitsubishi | 1E frame details |
| Omron | Host Link status word, FINS status offsets |
| Beckhoff | ADS symbol entry layout |
| DeviceNet | message group details |
| Name tables | HART, J1587, NMEA 2000 and BACnet tables from memory |

Every library device entry stays `verified: false` until it has worked on real equipment.
