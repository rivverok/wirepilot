"""Automatic updates: version compare, release parsing, download checks, /api/app/update."""

import hashlib
import socket
import sys

import httpx
import pytest

from wirepilot import __version__
from wirepilot.app import updater
from wirepilot.app.runner import ServerRunner
from wirepilot.app.settings import AppSettings


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def release(tag: str) -> dict:
    return {
        "tag_name": tag,
        "html_url": f"https://github.com/x/y/releases/tag/{tag}",
        "body": "notes",
        "assets": [
            {"name": f"wirepilot-setup-{tag[1:]}.exe", "size": 3, "browser_download_url": "https://example.invalid/a.exe"},
            {"name": f"wirepilot_{tag[1:]}_all.deb", "size": 3, "browser_download_url": "https://example.invalid/a.deb"},
            {"name": f"wirepilot-{tag[1:]}-py3-none-any.whl", "size": 3, "browser_download_url": "https://example.invalid/a.whl"},
        ],
    }


def test_version_compare():
    assert updater.parse_version("v0.2.10") == (0, 2, 10)
    assert updater.newer("0.2.10", "0.2.9") and not updater.newer("0.2.1", "0.2.1")
    assert not updater.newer("0.2.0", "0.2.1") and updater.newer("1.0", "0.9.9")


def test_pick_asset_for_this_system():
    a = updater.pick_asset(release("v9.0.0")["assets"], "9.0.0")
    if sys.platform == "win32":
        assert a["name"].endswith(".exe")
    elif sys.platform.startswith("linux"):
        assert a["name"].endswith(".deb")


def make_updater(**kw):
    return updater.Updater(enabled=lambda: kw.get("auto", True), busy=lambda: kw.get("busy", False), quit_app=lambda: None)


def test_check_reports_new_and_current(monkeypatch):
    u = make_updater()
    monkeypatch.setattr(updater, "fetch_latest", lambda timeout=15: release("v99.0.0"))
    st = u.check()
    assert st["state"] == "available" and st["latest"] == "99.0.0" and st["checked_at"]
    monkeypatch.setattr(updater, "fetch_latest", lambda timeout=15: release("v" + __version__))
    assert u.check()["state"] == "up_to_date"

    def offline(timeout=15):
        raise OSError("no network")

    monkeypatch.setattr(updater, "fetch_latest", offline)
    st = u.check()
    assert st["state"] == "error" and "no network" in st["message"]


def test_install_refused_outside_installed_app(monkeypatch):
    monkeypatch.setattr(updater, "can_self_install", lambda: False)
    with pytest.raises(RuntimeError):
        make_updater().install()


def test_download_checks_size_and_digest(monkeypatch, tmp_path):
    monkeypatch.setattr(updater, "config_dir", lambda: tmp_path)
    data = b"abc"

    class Resp:
        def __init__(self):
            self.left = data

        def read(self, n):
            out, self.left = self.left, b""
            return out

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(updater.urllib.request, "urlopen", lambda req, timeout=60: Resp())
    u = make_updater()
    good = {"name": "wirepilot-setup-9.exe", "size": 3, "browser_download_url": "https://example.invalid/x", "digest": "sha256:" + hashlib.sha256(data).hexdigest()}
    assert u._download(good).read_bytes() == data
    with pytest.raises(RuntimeError, match="expected 4"):
        u._download({**good, "size": 4})
    with pytest.raises(RuntimeError, match="SHA-256"):
        u._download({**good, "digest": "sha256:" + "0" * 64})


def test_update_route(monkeypatch):
    monkeypatch.setattr(updater, "fetch_latest", lambda timeout=15: release("v99.0.0"))
    r = ServerRunner(AppSettings(port=free_port()), persist=False)
    assert r.start(), r.error
    try:
        base = f"http://127.0.0.1:{r.port}"
        st = httpx.get(base + "/api/app/update").json()
        assert st["current"] == __version__ and st["auto_update"] is True
        st = httpx.post(base + "/api/app/update", json={"action": "check"}).json()
        assert st["latest"] == "99.0.0" and st["state"] == "available"
        assert httpx.post(base + "/api/app/update", json={"action": "nope"}).status_code == 400
        assert httpx.get(base + "/api/app/settings").json()["info"]["update"]["latest"] == "99.0.0"
        assert httpx.post(base + "/api/app/settings", json={"auto_update": False}).status_code == 200
        assert httpx.get(base + "/api/app/update").json()["auto_update"] is False
        assert not r.busy()
    finally:
        r.stop()
