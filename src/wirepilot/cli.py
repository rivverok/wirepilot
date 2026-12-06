"""Command line: wirepilot <command>.

  wirepilot serve [--host 0.0.0.0] [--port 8765] [--token T]   MCP over HTTP + web terminal
  wirepilot mcp                                                 MCP over stdio (for a local AI client)
  wirepilot app [--minimized]                                   desktop app: tray icon, server, Settings page
  wirepilot ports                                               list ports and identify adapters
  wirepilot term PORT [-b 9600] [-f 8N1] [--hex]                interactive terminal
  wirepilot hookup DEVICE [--pi]                                how to connect a device
  wirepilot devices [QUERY]                                     search the library
  wirepilot modbus PORT --unit 1 --address 0 [--count 2]        one Modbus read
  wirepilot scan-modbus PORT                                    find baud/framing/unit
  wirepilot autobaud PORT [--probe '\\r']                        guess the baud rate
  wirepilot probe HOST                                          industrial TCP port probe
  wirepilot checksum HEX [--identify]                           compute or identify checksums
  wirepilot analyze CAPTURE.jsonl                               analyse a saved capture
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from typing import Any

from . import __version__


def _print(obj: Any) -> None:
    print(json.dumps(obj, indent=2, default=str))


def _toolsets(spec: str | None) -> list[str] | None:
    """None = entry tools only (the rest through find_tools / tool_index / run_tool); otherwise extra
    toolset groups, areas or families to list directly."""
    if not spec or spec.strip().lower() in ("catalog", "core", "entry"):
        return None
    return [s.strip() for s in spec.split(",") if s.strip()]


def _toolbox():
    from .connection import ConnectionManager
    from .tools import build_toolbox

    m = ConnectionManager()
    return build_toolbox(m), m


def cmd_term(args: argparse.Namespace) -> int:
    """Interactive terminal: lines typed are sent (with the chosen line ending); received data prints live.
    Lines starting with ':' are commands: :hex 01 03 ..  :baud 19200  :framing 8E1  :mode hex|ascii  :analyze  :quit"""
    from .analysis import analyze_events
    from .connection import ConnectionManager
    from .util import parse_data, to_escaped

    m = ConnectionManager()
    kind = "sim" if args.port.startswith("sim:") else "serial"
    params: dict[str, Any] = {"baudrate": args.baud, "framing": args.framing} if kind == "serial" else {"device": args.port[4:], "baudrate": args.baud}
    if kind == "serial":
        params["port"] = args.port
    c = m.open(kind, **params)
    mode = {"hex": args.hex}
    eol = parse_data(args.eol, "ascii")
    stop = threading.Event()

    def pump() -> None:
        seen = 0
        while not stop.is_set():
            for e in c.events_since(seen, 1000):
                seen = e["seq"]
                if e["dir"] == "rx":
                    text = e["data"].hex(" ") + " " if mode["hex"] else to_escaped(e["data"]).replace("\\n", "\\n\n")
                    sys.stdout.write(f"\x1b[36m{text}\x1b[0m")
                    sys.stdout.flush()
                elif e["dir"] == "error":
                    print(f"\n[error] {e['meta'].get('text')}")
            time.sleep(0.02)

    print(f"connected {c.transport.describe()}  (:quit to exit, :help for commands)")
    threading.Thread(target=pump, daemon=True).start()
    try:
        for line in sys.stdin:
            line = line.rstrip("\r\n")
            if line.startswith(":"):
                cmd, _, rest = line[1:].partition(" ")
                if cmd in ("q", "quit", "exit"):
                    break
                if cmd == "hex":
                    c.write(parse_data(rest, "hex"))
                elif cmd == "baud":
                    print(c.transport.configure(baudrate=int(rest)))
                elif cmd == "framing":
                    print(c.transport.configure(framing=rest))
                elif cmd == "mode":
                    mode["hex"] = rest.strip() == "hex"
                elif cmd == "analyze":
                    _print(analyze_events(c.events_since(0, 100000), baudrate=c.transport.describe().get("baudrate")))
                else:
                    print(cmd_term.__doc__)
                continue
            c.write(parse_data(line, "ascii") + eol)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        m.close_all()
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="wirepilot", description="WirePilot: terminal, protocol stacks, diagnostics and MCP server for serial, CAN, I2C and Ethernet devices.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="MCP over HTTP plus the web terminal")
    s.add_argument("--host", default="127.0.0.1", help="0.0.0.0 to accept connections from the network (use --token)")
    s.add_argument("--port", type=int, default=8765)
    s.add_argument("--token", default=os.environ.get("WIREPILOT_TOKEN"), help="shared secret required on /mcp and /api (env WIREPILOT_TOKEN)")
    s.add_argument("--no-web", action="store_true")
    s.add_argument("--toolsets", default=os.environ.get("WIREPILOT_TOOLSETS"), help="extra tools listed directly to MCP clients: comma-separated toolset groups, areas or families (e.g. vehicles, modbus). Default: entry tools only; the rest are found with find_tools / tool_index and called with run_tool. Env WIREPILOT_TOOLSETS")

    ap = sub.add_parser("app", help="desktop app: tray icon running the MCP server and web terminal, with a Settings page")
    ap.add_argument("--minimized", action="store_true", help="do not open the browser")
    ap.add_argument("--no-tray", action="store_true", help="no tray icon; run until Ctrl+C")

    m = sub.add_parser("mcp", help="MCP over stdio")
    m.add_argument("--toolsets", default=os.environ.get("WIREPILOT_TOOLSETS"), help="as for serve")
    sub.add_parser("ports", help="list ports and identify adapters")

    t = sub.add_parser("term", help="interactive terminal")
    t.add_argument("port", help="COM3, /dev/ttyUSB0, loop://, sim:echo, sim:scpi")
    t.add_argument("-b", "--baud", type=int, default=9600)
    t.add_argument("-f", "--framing", default="8N1")
    t.add_argument("--hex", action="store_true", help="show received bytes as hex")
    t.add_argument("--eol", default="\\r\\n", help="appended to each typed line (default \\r\\n)")

    h = sub.add_parser("hookup", help="how to connect a device")
    h.add_argument("device")
    h.add_argument("--pi", action="store_true", help="connecting from a Raspberry Pi")

    d = sub.add_parser("devices", help="search the device/adapter/protocol library")
    d.add_argument("query", nargs="?", default="")

    mb = sub.add_parser("modbus", help="one Modbus RTU read")
    mb.add_argument("port")
    mb.add_argument("--baud", type=int, default=9600)
    mb.add_argument("--framing", default="8N1")
    mb.add_argument("--unit", type=int, default=1)
    mb.add_argument("--address", type=int, default=0)
    mb.add_argument("--count", type=int, default=1)
    mb.add_argument("--fc", type=int, default=3)
    mb.add_argument("--dtype", default="uint16")

    sm = sub.add_parser("scan-modbus", help="find baud/framing/unit of a Modbus RTU device")
    sm.add_argument("port")

    ab = sub.add_parser("autobaud", help="guess the baud rate")
    ab.add_argument("port")
    ab.add_argument("--probe", default=None)

    pr = sub.add_parser("probe", help="industrial TCP port probe")
    pr.add_argument("host")

    ck = sub.add_parser("checksum", help="compute or identify checksums")
    ck.add_argument("hex")
    ck.add_argument("--identify", action="store_true")

    an = sub.add_parser("analyze", help="analyse a saved capture (.jsonl)")
    an.add_argument("capture")

    args = p.parse_args(argv)

    if args.cmd == "serve":
        from .server import run_http

        run_http(args.host, args.port, args.token, web=not args.no_web, toolsets=_toolsets(args.toolsets))
        return 0
    if args.cmd == "app":
        from .app import main as app_main

        return app_main((["--minimized"] if args.minimized else []) + (["--no-tray"] if args.no_tray else []))
    if args.cmd == "mcp":
        from .server import run_stdio

        run_stdio(_toolsets(args.toolsets))
        return 0
    if args.cmd == "term":
        return cmd_term(args)

    tb, m = _toolbox()
    try:
        if args.cmd == "ports":
            _print(tb["list_ports"]())
        elif args.cmd == "hookup":
            _print(tb["hookup_guide"](args.device, "pi" if args.pi else "pc"))
        elif args.cmd == "devices":
            for r in tb["library_search"](args.query)["results"]:
                print(f"{r['kind']:8} {r['id']:36} {r['name']}")
        elif args.cmd in ("modbus", "scan-modbus", "autobaud"):
            kind_sim = args.port.startswith("sim:")
            if kind_sim:
                c = tb["open_sim"](args.port[4:], getattr(args, "baud", 9600), getattr(args, "framing", "8N1"))
            else:
                c = tb["open_serial"](args.port, getattr(args, "baud", 9600), getattr(args, "framing", "8N1"))
            cid = c["connection"]
            if args.cmd == "modbus":
                _print(tb["modbus_read"](cid, args.unit, args.address, args.count, args.fc, dtype=args.dtype))
            elif args.cmd == "scan-modbus":
                _print(tb["modbus_line_scan"](cid))
            else:
                _print(tb["autobaud"](cid, probe=args.probe))
        elif args.cmd == "probe":
            _print(tb["tcp_probe"](args.host))
        elif args.cmd == "checksum":
            _print(tb["checksum_identify"](args.hex) if args.identify else tb["checksum_compute"](args.hex))
        elif args.cmd == "analyze":
            from .analysis import analyze_events
            from .connection import load_capture

            _print(analyze_events(load_capture(args.capture)))
    except Exception as e:  # CLI: print the message, not a traceback
        print(f"error: {e}", file=sys.stderr)
        return 1
    finally:
        m.close_all()
    return 0


if __name__ == "__main__":
    sys.exit(main())
