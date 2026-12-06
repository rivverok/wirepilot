"""Desktop app: settings, server runner, /api/app routes, cross-site guard."""

import json
import socket
import time

import httpx
import pytest

from wirepilot.app import autostart
from wirepilot.app.runner import ServerRunner
from wirepilot.app.settings import AppSettings, load_settings, save_settings


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_settings_defaults_and_validation(tmp_path):
    s = AppSettings()
    assert s.start_with_windows is False
    assert s.allow_network is False and s.host == "127.0.0.1" and s.effective_token is None
    with pytest.raises(ValueError):
        s.update({"port": 80})
    with pytest.raises(ValueError):
        s.update({"token": "short"})
    changed = s.update({"allow_network": True, "toolsets": ["all"]})  # old setting: ignored
    assert set(changed) == {"allow_network"}
    assert s.host == "0.0.0.0" and len(s.token) >= 24 and s.effective_token == s.token
    assert not hasattr(s, "toolsets")
    path = tmp_path / "settings.json"
    save_settings(s, path)
    assert json.loads(path.read_text(encoding="utf-8"))["allow_network"] is True
    assert load_settings(path).token == s.token
    assert load_settings(tmp_path / "missing.json").port == 8765


def test_autostart_command_is_minimized():
    cmd = autostart.launch_command()
    assert cmd[-1] == "--minimized"


@pytest.fixture
def runner():
    r = ServerRunner(AppSettings(port=free_port()), persist=False)
    assert r.start(), r.error
    yield r
    r.stop()


def test_app_settings_routes_and_restart(runner):
    base = f"http://127.0.0.1:{runner.port}"
    j = httpx.get(base + "/api/app/settings").json()
    assert j["info"]["running"] and "toolsets" not in j["settings"]
    assert "claude mcp add --transport http" in j["info"]["clients"]["claude_code_local"]
    ai = j["info"]["ai_listing"]
    assert ai["tools"] < 20 and ai["bytes"] < 12000 and ai["all_tools"] > 250

    r = httpx.post(base + "/api/app/settings", json={"token": "a-new-token-value-123", "open_browser_on_start": False})
    assert r.status_code == 200 and r.json()["restarting"] is True
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        time.sleep(0.3)
        try:
            if httpx.get(base + "/api/app/settings", timeout=1).json()["settings"]["token"] == "a-new-token-value-123":
                break
        except httpx.HTTPError:
            pass
    else:
        pytest.fail("server did not come back after restart")
    assert runner.settings.open_browser_on_start is False
    assert httpx.post(base + "/api/app/settings", json={"port": 12}).status_code == 400


def test_cross_site_requests_refused(runner):
    base = f"http://127.0.0.1:{runner.port}"
    ok = httpx.post(base + "/api/tool/list_connections", json={})
    assert ok.status_code == 200
    # A web page can send text/plain POSTs without a CORS preflight: refused.
    r = httpx.post(base + "/api/tool/list_connections", content="{}", headers={"Content-Type": "text/plain"})
    assert r.status_code == 403
    r = httpx.post(base + "/api/tool/list_connections", json={}, headers={"Origin": "http://evil.example"})
    assert r.status_code == 403
    r = httpx.post(base + "/api/tool/list_connections", json={}, headers={"Origin": base})
    assert r.status_code == 200


def test_tray_icon_draws():
    pytest.importorskip("PIL")
    from wirepilot.app.tray import make_icon

    img = make_icon(256)
    assert img.size == (256, 256) and img.getpixel((128, 128))[3] == 255
