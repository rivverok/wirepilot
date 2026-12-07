"""Tray icon (Windows notification area, Linux app indicator, macOS menu bar) via pystray."""

from __future__ import annotations

import sys
import threading
import webbrowser

from .. import APP_NAME, __version__
from . import autostart
from .runner import ServerRunner


def make_icon(size: int = 64):
    """The app icon, drawn at run time: a dark rounded square with a terminal prompt and a signal trace."""
    from PIL import Image, ImageDraw

    s = size / 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([1 * s, 1 * s, 63 * s, 63 * s], radius=12 * s, fill=(15, 20, 25, 255), outline=(79, 163, 255, 255), width=max(1, round(3 * s)))
    w = max(2, round(5 * s))
    d.line([(13 * s, 18 * s), (25 * s, 28 * s), (13 * s, 38 * s)], fill=(79, 163, 255, 255), width=w, joint="curve")
    trace = [(30 * s, 46 * s), (36 * s, 46 * s), (36 * s, 34 * s), (43 * s, 34 * s), (43 * s, 46 * s), (50 * s, 46 * s), (50 * s, 34 * s), (54 * s, 34 * s)]
    d.line(trace, fill=(127, 209, 185, 255), width=max(2, round(4 * s)), joint="curve")
    return img


def run_tray(runner: ServerRunner) -> None:
    import pystray

    def status_text(_item=None) -> str:
        if runner.error and not runner.info()["running"]:
            return f"Not running: {runner.error}"
        where = "network + this PC" if runner.settings.allow_network else "this PC only"
        return f"Running on port {runner.port} ({where})"

    def open_terminal(icon=None, item=None) -> None:
        webbrowser.open(runner.local_url("/"))

    def open_settings(icon=None, item=None) -> None:
        url = runner.local_url("/")
        webbrowser.open(url + ("&" if "?" in url else "?") + "view=settings")

    def toggle_autostart(icon, item) -> None:
        try:
            runner.apply({"start_with_windows": not autostart.is_enabled()})
        except ValueError as e:
            icon.notify(str(e), APP_NAME)

    def toggle_network(icon, item) -> None:
        runner.apply({"allow_network": not runner.settings.allow_network})

    def quit_app(icon, item) -> None:
        icon.stop()

    def update_label(_item=None) -> str:
        u = runner.updater
        if u.state in ("available", "waiting") and u.latest:
            return f"Update to {u.latest} now"
        if u.state in ("checking", "downloading", "installing"):
            return u.message or "Checking for updates…"
        return "Check for updates"

    def check_updates(icon, item) -> None:
        u = runner.updater

        def work() -> None:
            if u.state in ("available", "waiting"):
                try:
                    u.install()
                except RuntimeError as e:
                    icon.notify(str(e), APP_NAME)
                return
            st = u.check()
            icon.notify(st["message"] or "Checked for updates.", APP_NAME)
            if st["state"] == "available" and st["can_install"] and st["auto_update"] and not runner.busy():
                u.install()

        threading.Thread(target=work, daemon=True).start()

    login_label = "Start with Windows" if sys.platform == "win32" else "Start at login"
    menu = pystray.Menu(
        pystray.MenuItem(f"{APP_NAME} {__version__}", None, enabled=False),
        pystray.MenuItem(status_text, None, enabled=False),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Open terminal", open_terminal, default=True),
        pystray.MenuItem("Settings and AI connection", open_settings),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Allow other computers (MCP over the network)", toggle_network, checked=lambda item: runner.settings.allow_network),
        pystray.MenuItem(login_label, toggle_autostart, checked=lambda item: autostart.is_enabled(), visible=autostart.supported()),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem(update_label, check_updates),
        pystray.MenuItem("Quit", quit_app),
    )
    icon = pystray.Icon("app", make_icon(64), APP_NAME, menu)
    runner.quit_app = icon.stop
    runner.notify = lambda msg: icon.notify(msg, APP_NAME)
    runner.on_change = lambda: (icon.update_menu(), setattr(icon, "title", f"{APP_NAME}: {status_text()}"))
    icon.title = f"{APP_NAME}: {status_text()}"
    icon.run()
