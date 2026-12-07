"""Automatic updates from the project's GitHub releases.

The app checks the latest release one minute after it starts and then every few hours. When a newer
version is out and automatic updates are on, it downloads the Windows installer, checks its size and
SHA-256 against what GitHub reports, runs it silently and quits; the installer replaces the files and
starts the new version (installer.iss: /RELAUNCH). An update waits while a connection is open, so it
never cuts a live session; "Update now" (tray or Settings) installs regardless.

Only the installed Windows app installs updates itself. Elsewhere (pip install, Raspberry Pi service)
the check still reports a newer version and says how to install it.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Callable

from .. import APP_NAME, APP_REPO, APP_SLUG, __version__
from .settings import config_dir

log = logging.getLogger(__name__)

FIRST_CHECK_S = 60
CHECK_EVERY_S = 3 * 3600
RETRY_WHILE_BUSY_S = 300
USER_AGENT = f"{APP_NAME}-updater/{__version__}"


def parse_version(text: str) -> tuple[int, ...]:
    """'v0.2.10' -> (0, 2, 10). Non-numeric parts end the version."""
    nums = re.findall(r"\d+", (text or "").split("-")[0].split("+")[0])
    return tuple(int(n) for n in nums[:4]) or (0,)


def newer(latest: str, current: str = __version__) -> bool:
    return parse_version(latest) > parse_version(current)


def can_self_install() -> bool:
    """True for the installed Windows app (PyInstaller exe), which updates through its installer."""
    return sys.platform == "win32" and bool(getattr(sys, "frozen", False))


def pick_asset(assets: list[dict], version: str) -> dict | None:
    if sys.platform == "win32":
        want = re.compile(rf"^{APP_SLUG}-setup-.*\.exe$", re.I)
    elif sys.platform.startswith("linux"):
        want = re.compile(rf"^{APP_SLUG}_.*_all\.deb$", re.I)
    else:
        want = re.compile(rf"^{APP_SLUG}-.*\.whl$", re.I)
    return next((a for a in assets if want.match(a.get("name", ""))), None)


def fetch_latest(timeout: float = 15) -> dict:
    req = urllib.request.Request(
        f"https://api.github.com/repos/{APP_REPO}/releases/latest",
        headers={"Accept": "application/vnd.github+json", "User-Agent": USER_AGENT},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


class Updater:
    def __init__(self, enabled: Callable[[], bool], busy: Callable[[], bool], quit_app: Callable[[], None],
                 notify: Callable[[str], None] | None = None, on_change: Callable[[], None] | None = None):
        self.enabled = enabled  # settings.auto_update
        self.busy = busy  # True while a connection is open
        self.quit_app = quit_app
        self.notify = notify or (lambda msg: None)
        self.on_change = on_change or (lambda: None)
        self.state = "idle"  # idle checking up_to_date available waiting downloading installing error
        self.latest: str | None = None
        self.release_url: str | None = None
        self.notes: str = ""
        self.message = ""
        self.checked_at: float | None = None
        self._asset: dict | None = None
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ---- status ------------------------------------------------------------------------
    def status(self) -> dict:
        return {
            "current": __version__,
            "latest": self.latest,
            "state": self.state,
            "message": self.message,
            "checked_at": self.checked_at,
            "release_url": self.release_url,
            "notes": self.notes,
            "auto_update": self.enabled(),
            "can_install": can_self_install(),
        }

    def _set(self, state: str, message: str = "") -> None:
        self.state, self.message = state, message
        try:
            self.on_change()
        except Exception:  # a tray refresh error must not stop the updater
            log.exception("on_change failed")

    # ---- background loop ----------------------------------------------------------------
    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="updater", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def _loop(self) -> None:
        delay = FIRST_CHECK_S
        while not self._stop.is_set():
            self._wake.wait(delay)
            self._wake.clear()
            if self._stop.is_set():
                return
            delay = CHECK_EVERY_S
            try:
                self.check()
                if self.state in ("available", "waiting") and self.enabled() and can_self_install():
                    if self.busy():
                        self._set("waiting", f"{APP_NAME} {self.latest} is ready; it installs when no connection is open.")
                        delay = RETRY_WHILE_BUSY_S
                    else:
                        self.install()
            except Exception as e:
                log.warning("update check failed: %s", e)
                self._set("error", f"Update check failed: {e}")

    # ---- actions ------------------------------------------------------------------------
    def check(self) -> dict:
        """Ask GitHub for the latest release. Never installs."""
        with self._lock:
            prev = self.state
            self._set("checking")
            try:
                rel = fetch_latest()
            except Exception as e:
                self._set("error", f"Could not reach GitHub: {e}")
                return self.status()
            self.checked_at = time.time()
            tag = rel.get("tag_name") or ""
            self.latest = tag.lstrip("vV")
            self.release_url = rel.get("html_url")
            self.notes = (rel.get("body") or "")[:2000]
            self._asset = pick_asset(rel.get("assets") or [], self.latest)
            if not newer(self.latest):
                self._set("up_to_date", f"{APP_NAME} {__version__} is the latest version.")
            elif can_self_install() and self._asset is None:
                self._set("error", f"{APP_NAME} {self.latest} is out, but its release has no installer for this system.")
            elif can_self_install():
                self._set("waiting" if prev == "waiting" else "available", f"{APP_NAME} {self.latest} is available (you have {__version__}).")
            else:
                how = (f"sudo apt install ./{self._asset['name']}" if self._asset and self._asset["name"].endswith(".deb")
                       else f"pip install -U {APP_SLUG}")
                self._set("available", f"{APP_NAME} {self.latest} is available (you have {__version__}). Download it from the release page and install it: {how}")
            return self.status()

    def check_soon(self) -> None:
        """Run a check (and, with automatic updates on, an install) on the background thread now."""
        self._wake.set()

    def install(self) -> dict:
        """Download the installer, verify it, run it silently and quit the app."""
        if not can_self_install():
            raise RuntimeError("this copy cannot update itself; install the new version from the release page")
        if self._asset is None or not self.latest or not newer(self.latest):
            self.check()
            if self._asset is None or not newer(self.latest or ""):
                return self.status()
        asset, version = self._asset, self.latest
        log.info("updating to %s %s…", APP_NAME, version)
        self._set("downloading", f"Downloading {APP_NAME} {version}…")
        self.notify(f"Updating to {APP_NAME} {version}…")
        try:
            path = self._download(asset)
        except Exception as e:
            log.warning("update download failed: %s", e)
            self._set("error", f"Download failed: {e}")
            return self.status()
        self._set("installing", f"Installing {APP_NAME} {version}; the app restarts by itself.")
        logfile = path.with_suffix(".log")
        flags = 0x00000008 | 0x00000200  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        subprocess.Popen([str(path), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/CLOSEAPPLICATIONS", "/RELAUNCH", f"/LOG={logfile}"],
                         creationflags=flags, close_fds=True, cwd=str(path.parent))
        threading.Timer(1.0, self.quit_app).start()
        return self.status()

    def _download(self, asset: dict) -> Path:
        folder = config_dir() / "updates"
        folder.mkdir(parents=True, exist_ok=True)
        for old in folder.glob("*"):
            try:
                old.unlink()
            except OSError:
                pass
        path = folder / asset["name"]
        part = path.with_suffix(path.suffix + ".part")
        req = urllib.request.Request(asset["browser_download_url"], headers={"User-Agent": USER_AGENT, "Accept": "application/octet-stream"})
        h = hashlib.sha256()
        size = 0
        with urllib.request.urlopen(req, timeout=60) as r, open(part, "wb") as f:
            while chunk := r.read(1 << 20):
                f.write(chunk)
                h.update(chunk)
                size += len(chunk)
        if asset.get("size") and size != asset["size"]:
            part.unlink(missing_ok=True)
            raise RuntimeError(f"downloaded {size} bytes, expected {asset['size']}")
        digest = asset.get("digest") or ""
        if digest.startswith("sha256:") and digest[7:].lower() != h.hexdigest():
            part.unlink(missing_ok=True)
            raise RuntimeError("SHA-256 of the download does not match the release")
        os.replace(part, path)
        return path
