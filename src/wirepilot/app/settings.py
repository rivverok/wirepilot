"""Desktop app settings, kept as JSON in the user's settings folder.

Windows: %APPDATA%\\<slug>\\settings.json. Linux: $XDG_CONFIG_HOME/<slug>/settings.json. macOS: ~/Library/Application Support/<slug>/.
"""

from __future__ import annotations

import json
import os
import secrets
import sys
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

from .. import APP_SLUG


def config_dir() -> Path:
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / APP_SLUG


@dataclass
class AppSettings:
    port: int = 8765
    allow_network: bool = False  # bind 0.0.0.0 (token always required) instead of 127.0.0.1
    token: str = ""
    toolsets: list[str] = field(default_factory=list)  # [] = core tools + catalog; ["all"] = everything
    start_with_windows: bool = False  # mirrors the OS autostart entry; default off
    open_browser_on_start: bool = True

    @property
    def host(self) -> str:
        return "0.0.0.0" if self.allow_network else "127.0.0.1"

    @property
    def effective_token(self) -> str | None:
        """The token the server requires: always one on the network, none on localhost only."""
        return self.token if self.allow_network else None

    def ensure_token(self) -> None:
        if not self.token:
            self.token = secrets.token_urlsafe(24)

    def to_dict(self) -> dict:
        return asdict(self)

    def update(self, data: dict) -> list[str]:
        """Apply known keys from data with type checks. Returns the names that changed."""
        changed = []
        for f in fields(self):
            if f.name not in data:
                continue
            value = data[f.name]
            if f.name == "port":
                value = int(value)
                if not 1024 <= value <= 65535:
                    raise ValueError("port must be 1024-65535")
            elif f.name == "toolsets":
                if isinstance(value, str):
                    value = [v.strip() for v in value.split(",") if v.strip()]
                value = [str(v) for v in value]
            elif f.name == "token":
                value = str(value).strip()
                if value and len(value) < 12:
                    raise ValueError("token must be at least 12 characters")
            else:
                value = bool(value)
            if getattr(self, f.name) != value:
                setattr(self, f.name, value)
                changed.append(f.name)
        if self.allow_network:
            self.ensure_token()
        return changed


def settings_path() -> Path:
    return config_dir() / "settings.json"


def load_settings(path: Path | None = None) -> AppSettings:
    path = path or settings_path()
    s = AppSettings()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        s.update({k: v for k, v in data.items() if k in {f.name for f in fields(s)}})
    except (OSError, ValueError, TypeError):
        pass
    return s


def save_settings(s: AppSettings, path: Path | None = None) -> None:
    path = path or settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(s.to_dict(), indent=2) + "\n", encoding="utf-8", newline="\n")
    os.replace(tmp, path)
