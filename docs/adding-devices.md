# Adding devices, adapters and protocols

The library is a folder of YAML files in `src/wirepilot/library/`. Adding knowledge means adding or editing one file; no code changes. The loader picks up every `*.yaml` at start-up. Extra folders (your own, not committed) can be added with the `WIREPILOT_LIBRARY` environment variable, paths separated by `;` on Windows and `:` on Linux; entries there override built-in ones with the same id.

The file name is the id: `devices/allen-bradley-powerflex-525.yaml` is `allen-bradley-powerflex-525`.

## Device file

```yaml
vendor: Allen-Bradley (Rockwell Automation)
model: PowerFlex 525
name: Allen-Bradley PowerFlex 525 AC drive
category: ac-drive                 # ac-drive, plc, energy-meter, instrument, sensor, servo, generic
aliases: [pf525, 25b]              # words people search with
summary: One line.
protocols: [modbus-rtu, ethernet-ip]   # ids from library/protocols
verified: false                    # true only after it has worked on real hardware
interfaces:
  - type: rs485                    # rs232 rs485 rs422 ttl can ethernet i2c spi usb
    protocol: modbus-rtu
    port: Where on the device
    connector: RJ45 / DB9 / screw terminals
    pinout: {"4": "...", "5": "..."}
    defaults: {baudrate: 19200, framing: 8N1, unit: 100}
    device_settings:               # what to set on the device's keypad/software
      C124 [RS485 Node Addr]: Modbus unit id
    wiring: ["..."]
    termination: "..."
    notes: ["..."]
registers:                         # zero-based addresses, or 4xxxx/3xxxx numbers as `register`
  logic_status: {address: 8448, access: read (FC03)}   # optional: fc, dtype (float32, int32...), units
first_steps: ["...", "..."]        # the exact sequence that worked
troubleshooting: ["symptom: cause and fix"]
references: ["manual title and section"]
```

`hookup_guide` builds its answer from `interfaces`: for each one it adds the best adapters whose `provides` list contains the interface `type` and whose `hosts` include `pc` or `pi`.

It also adds `commands`, which the Devices tab shows as buttons and the AI can pass to `run_tool`:

| Source | Becomes |
|---|---|
| Each readable entry in `registers` with `address` or `register` (Modbus interfaces) | "Read <name>" with `modbus_read`: unit from `defaults`, function code from `fc`, the 3xxxx/4xxxx range, or the note mentioning FC04/input registers; count 2 for 32-bit `dtype` |
| Each entry with `oid` (SNMP interfaces) | "Read <name>" with `snmp_get` |
| Recipes in `src/wirepilot/recipes.yaml` whose `protocols` contain the interface's `protocol` | that command with the interface `defaults` filled in where a field has the same name (`unit`, `node`, `station`, `rack`, `slot`...) |

To offer a new kind of command, add a recipe to `recipes.yaml` (format in `recipes.py`); `tests/test_recipes.py` checks it against the tool signatures. A field whose values are standardised (object indexes, PIDs, parameter numbers, commands) gets `choices: <list id>` with a list in `presets.yaml` (format in `presets.py`): the web UI shows it as a searchable drop-down with descriptions, and picking an entry can fill other fields through `set`.

## Adapter file

```yaml
name: Product name
chip: FTDI FT232R
summary: Why you would pick it.
provides: [rs485]                  # interface types it gives you
hosts: [pc, pi]
rank: 10                           # lower is suggested first
usb_ids: ["0403:6001"]             # VID:PID, lower-case hex; list_ports uses these to name plugged-in adapters
drivers: {windows: "...", linux: "..."}
wiring: ["..."]
notes: ["..."]
verified: false
```

## Protocol file

```yaml
name: Modbus RTU
summary: ...
physical: [rs485, rs232]
defaults: {baudrate: 19200, framing: 8E1}
status: implemented | partial | planned | information only
tools: [modbus_read, modbus_line_scan]   # tools that apply
troubleshooting: ["..."]
```

## After connecting a new device

1. Copy `devices/generic-modbus-rtu-device.yaml` (or the closest entry) to `devices/<vendor>-<model>.yaml`.
2. Fill in what you actually used: port, pinout, settings, and the first commands that got an answer.
3. Write down every problem met on the way under `troubleshooting`.
4. Set `verified: true` only for what was confirmed.
5. Run `pytest` (the library test checks every file loads and every protocol id exists), then commit.

An AI session that has just got a device working can write this file itself: ask it to "add this device to the library".
