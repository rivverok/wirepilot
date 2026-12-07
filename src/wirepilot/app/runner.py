"""Runs the HTTP server (MCP + web terminal) in a background thread, and restarts it when settings change.

Also adds the /api/app/* routes the web page's Settings tab uses. Those answer only to requests from
this computer (loopback), even when the server accepts MCP clients from the network.
"""

from __future__ import annotations

import json
import socket
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .. import APP_NAME, APP_SLUG, __version__
from . import autostart
from .settings import AppSettings, save_settings
from .updater import Updater

LOOPBACK = {"127.0.0.1", "::1", "localhost"}
RESTART_KEYS = {"port", "allow_network", "token"}


def port_free(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


def running_instance(port: int) -> dict | None:
    """The /healthz answer of a server already on this port, or None."""
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1.5) as r:
            data = json.loads(r.read())
        return data if data.get("ok") else None
    except (OSError, ValueError):
        return None


class ServerRunner:
    def __init__(self, settings: AppSettings, on_change: Callable[[], None] | None = None, persist: bool = True):
        self.settings = settings
        self.on_change = on_change or (lambda: None)
        self.persist = persist
        self.port = settings.port  # the port actually in use (may differ if the setting was busy)
        self.error = ""
        self._server: Any = None
        self._thread: threading.Thread | None = None
        self._manager: Any = None
        self._mcp: Any = None
        self._listing: dict | None = None
        self._lock = threading.Lock()
        # set by the tray: how to quit the app (for an update) and show a notification
        self.quit_app: Callable[[], None] = lambda: None
        self.notify: Callable[[str], None] = lambda msg: log(msg)
        self.updater = Updater(enabled=lambda: self.settings.auto_update, busy=self.busy,
                               quit_app=lambda: self.quit_app(), notify=lambda m: self.notify(m), on_change=lambda: self.on_change())

    def busy(self) -> bool:
        """True while a connection is open (an automatic update waits for that)."""
        try:
            return bool(self._manager is not None and self._manager.list())
        except Exception:
            return False

    # ---- addresses shown to the user -------------------------------------------------
    def local_url(self, path: str = "/") -> str:
        url = f"http://127.0.0.1:{self.port}{path}"
        tok = self.settings.effective_token
        return url + (f"?token={tok}" if tok and path == "/" else "")

    def info(self) -> dict:
        from ..server import local_addresses

        tok = self.settings.effective_token
        hosts = ["127.0.0.1"] + (local_addresses() if self.settings.allow_network else [])
        endpoints = [f"http://{h}:{self.port}/mcp" for h in hosts]
        local_mcp = endpoints[0]
        net_mcp = endpoints[1] if len(endpoints) > 1 else None
        header = f' --header "Authorization: Bearer {tok}"' if tok else ""
        clients = {
            "claude_code_local": f"claude mcp add --transport http {APP_SLUG} {local_mcp}{header}",
            "claude_desktop": json.dumps({"mcpServers": {APP_SLUG: {"command": "npx", "args": ["mcp-remote", local_mcp] + (["--header", f"Authorization: Bearer {tok}"] if tok else [])}}}, indent=2),
        }
        cli = Path(sys.executable).with_name(f"{APP_SLUG}-cli.exe") if getattr(sys, "frozen", False) else None
        if cli is not None and cli.exists():
            # Claude Desktop without Node.js: its own server process over stdio (do not open the same port in both).
            clients["claude_desktop_stdio"] = json.dumps({"mcpServers": {APP_SLUG: {"command": str(cli), "args": ["mcp"]}}}, indent=2)
        if net_mcp:
            clients["claude_code_other_pc"] = f"claude mcp add --transport http {APP_SLUG} {net_mcp}{header}"
        return {
            "app": APP_NAME,
            "version": __version__,
            "running": self._thread is not None and self._thread.is_alive(),
            "port": self.port,
            "error": self.error,
            "mcp_endpoints": endpoints,
            "web": self.local_url("/"),
            "clients": clients,
            "autostart_supported": autostart.supported(),
            "update": self.updater.status(),
            "ai_listing": self.ai_listing(),
        }

    def ai_listing(self) -> dict | None:
        """What MCP clients are shown: entry tools and their size, against the full toolbox."""
        if self._mcp is None:
            return None
        if self._listing is None:
            from ..server import listing_size

            self._listing = listing_size(self._mcp)
        return self._listing

    # ---- server lifecycle -----------------------------------------------------------
    def start(self) -> bool:
        import uvicorn

        from ..server import build_http_app

        with self._lock:
            s = self.settings
            port = s.port
            if not port_free(port, s.host if s.allow_network else "127.0.0.1"):
                port = next((p for p in range(s.port + 1, s.port + 20) if port_free(p, s.host)), 0)
                if not port:
                    self.error = f"port {s.port} and the next 19 are in use"
                    return False
                self.error = f"port {s.port} was in use; running on {port}"
            else:
                self.error = ""
            self.port = port
            app, self._manager = build_http_app(s.host, s.effective_token, True, extra_routes=self._add_routes)
            config = uvicorn.Config(app, host=s.host, port=port, log_level="warning", log_config=None)
            self._server = uvicorn.Server(config)
            self._thread = threading.Thread(target=self._server.run, name="http-server", daemon=True)
            self._thread.start()
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if self._server.started:
                return True
            if not self._thread.is_alive():
                self.error = self.error or "the server stopped while starting"
                return False
            time.sleep(0.05)
        self.error = "the server did not start within 15 s"
        return False

    def stop(self) -> None:
        with self._lock:
            if self._server is not None:
                self._server.should_exit = True
            if self._thread is not None:
                self._thread.join(timeout=10)
            if self._manager is not None:
                self._manager.close_all()
            self._server = self._thread = self._manager = None

    def restart(self) -> None:
        self.stop()
        self.start()
        self.on_change()

    # ---- settings ---------------------------------------------------------------------
    def apply(self, data: dict) -> dict:
        """Change settings. Saves them, updates autostart, and restarts the server if needed."""
        changed = self.settings.update(data)
        if "start_with_windows" in changed:
            try:
                autostart.set_enabled(self.settings.start_with_windows)
            except Exception as e:  # registry or file errors: report, keep the old value
                self.settings.start_with_windows = not self.settings.start_with_windows
                raise ValueError(f"could not change start at login: {e}") from e
        if self.persist:
            save_settings(self.settings)
        restart = bool(RESTART_KEYS & set(changed))
        if restart:
            threading.Timer(0.3, self.restart).start()
        else:
            self.on_change()
        return {"changed": changed, "restarting": restart}

    def _add_routes(self, server: Any) -> None:
        from starlette.requests import Request
        from starlette.responses import JSONResponse

        self._mcp = server
        self._listing = None

        def local_only(request: Request) -> JSONResponse | None:
            host = request.client.host if request.client else ""
            if host not in LOOPBACK:
                return JSONResponse({"error": "app settings can only be changed on this computer"}, status_code=403)
            return None

        @server.custom_route("/api/app/settings", methods=["GET"])
        async def get_settings(request: Request) -> JSONResponse:
            refused = local_only(request)
            if refused:
                return refused
            s = self.settings.to_dict()
            s["start_with_windows"] = autostart.is_enabled() if autostart.supported() else False
            return JSONResponse({"settings": s, "info": self.info()})

        @server.custom_route("/api/app/settings", methods=["POST"])
        async def post_settings(request: Request) -> JSONResponse:
            refused = local_only(request)
            if refused:
                return refused
            try:
                data = await request.json()
                if data.pop("new_token", False):
                    import secrets

                    data["token"] = secrets.token_urlsafe(24)
                result = self.apply(data)
            except (ValueError, TypeError) as e:
                return JSONResponse({"error": str(e)}, status_code=400)
            new_port = self.settings.port if result["restarting"] else self.port
            tok = self.settings.effective_token
            result["reload_url"] = f"http://127.0.0.1:{new_port}/" + (f"?token={tok}" if tok else "")
            return JSONResponse(result)

        @server.custom_route("/api/app/update", methods=["GET"])
        async def get_update(request: Request) -> JSONResponse:
            refused = local_only(request)
            if refused:
                return refused
            return JSONResponse(self.updater.status())

        @server.custom_route("/api/app/update", methods=["POST"])
        async def post_update(request: Request) -> JSONResponse:
            """{"action": "check"} asks GitHub for the latest release; {"action": "install"} downloads it, installs it and restarts."""
            refused = local_only(request)
            if refused:
                return refused
            import anyio

            try:
                action = (await request.json()).get("action")
            except (ValueError, AttributeError):
                action = None
            if action == "check":
                return JSONResponse(await anyio.to_thread.run_sync(self.updater.check))
            if action == "install":
                try:
                    return JSONResponse(await anyio.to_thread.run_sync(self.updater.install))
                except RuntimeError as e:
                    return JSONResponse({"error": str(e)}, status_code=400)
            return JSONResponse({"error": 'action must be "check" or "install"'}, status_code=400)


def log(msg: str) -> None:
    print(f"{APP_NAME}: {msg}", file=sys.stderr)
