"""Start the desktop app when the user logs in. Off unless the user turns it on.

Windows: a value under HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run (no admin rights needed).
Linux desktops: ~/.config/autostart/<slug>.desktop. Other systems: not supported.
"""

from __future__ import annotations

import os
import shlex
import sys
from pathlib import Path

from .. import APP_NAME, APP_SLUG

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def launch_command() -> list[str]:
    """The command that starts the tray app: the frozen exe, or pythonw -m <pkg>.app."""
    if getattr(sys, "frozen", False):
        return [sys.executable, "--minimized"]
    exe = Path(sys.executable)
    if sys.platform == "win32":
        pyw = exe.with_name("pythonw.exe")
        if pyw.exists():
            exe = pyw
    return [str(exe), "-m", f"{__package__}", "--minimized"]


def _win_cmdline(argv: list[str]) -> str:
    return " ".join(f'"{a}"' if (" " in a or not a) else a for a in argv)


def _desktop_file() -> Path:
    base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / "autostart" / f"{APP_SLUG}.desktop"


def supported() -> bool:
    return sys.platform == "win32" or sys.platform.startswith("linux")


def is_enabled() -> bool:
    if sys.platform == "win32":
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as k:
                winreg.QueryValueEx(k, APP_NAME)
            return True
        except OSError:
            return False
    if sys.platform.startswith("linux"):
        return _desktop_file().exists()
    return False


def set_enabled(enabled: bool) -> None:
    cmd = launch_command()
    if sys.platform == "win32":
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            if enabled:
                winreg.SetValueEx(k, APP_NAME, 0, winreg.REG_SZ, _win_cmdline(cmd))
            else:
                try:
                    winreg.DeleteValue(k, APP_NAME)
                except FileNotFoundError:
                    pass
        return
    if sys.platform.startswith("linux"):
        f = _desktop_file()
        if enabled:
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(
                "[Desktop Entry]\nType=Application\n"
                f"Name={APP_NAME}\nExec={' '.join(shlex.quote(a) for a in cmd)}\n"
                "X-GNOME-Autostart-enabled=true\n",
                encoding="utf-8",
                newline="\n",
            )
        elif f.exists():
            f.unlink()
        return
    if enabled:
        raise RuntimeError("start at login is not supported on this system")
