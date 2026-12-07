"""Desktop app: a tray icon that runs the MCP server and web terminal, with a Settings page.

Start it with the installed shortcut, `<cli> app`, or `python -m <package>.app`.
Options: --minimized (do not open the browser), --no-tray (run the server only, Ctrl+C to stop).
"""

from __future__ import annotations

import argparse
import logging
import sys
import threading
import webbrowser

from .. import APP_NAME, __version__
from . import autostart
from .runner import ServerRunner, running_instance
from .settings import config_dir, load_settings


def _log_to_file() -> None:
    """A windowed exe has no console: send output and errors to a log file in the settings folder."""
    folder = config_dir()
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "app.log"
    if path.exists() and path.stat().st_size > 1_000_000:
        path.replace(path.with_suffix(".log.1"))
    stream = open(path, "a", encoding="utf-8", buffering=1)
    if sys.stdout is None:
        sys.stdout = stream
    if sys.stderr is None:
        sys.stderr = stream
    logging.basicConfig(stream=stream, level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="app", description=f"{APP_NAME} desktop app (tray icon, MCP server, web terminal)")
    p.add_argument("--minimized", action="store_true", help="do not open the browser at start (used by start at login)")
    p.add_argument("--no-tray", action="store_true", help="no tray icon; run until Ctrl+C")
    p.add_argument("--version", action="version", version=__version__)
    args = p.parse_args(argv)

    _log_to_file()
    settings = load_settings()
    # The registry/autostart file is the source of truth for "start with Windows".
    settings.start_with_windows = autostart.is_enabled() if autostart.supported() else False

    existing = running_instance(settings.port)
    if existing:
        # Already running: show it instead of starting a second copy.
        tok = settings.effective_token
        webbrowser.open(f"http://127.0.0.1:{settings.port}/" + (f"?token={tok}" if tok else ""))
        return 0

    runner = ServerRunner(settings)
    if not runner.start():
        logging.error("server did not start: %s", runner.error)
    logging.info("%s %s on port %s (network %s)", APP_NAME, __version__, runner.port, settings.allow_network)

    if not args.minimized and (settings.open_browser_on_start or runner.error):
        threading.Timer(0.5, webbrowser.open, (runner.local_url("/"),)).start()

    runner.updater.start()

    if args.no_tray:
        print(f"{APP_NAME} running: {runner.local_url('/')}  (Ctrl+C to stop)")
        done = threading.Event()
        runner.quit_app = done.set
        try:
            while not done.wait(1):
                pass
        except KeyboardInterrupt:
            pass
        runner.updater.stop()
        runner.stop()
        return 0

    from .tray import run_tray

    run_tray(runner)
    runner.updater.stop()
    runner.stop()
    return 0
