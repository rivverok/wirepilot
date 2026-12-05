"""Build dist/<slug>_<version>_all.deb for Raspberry Pi OS (Bookworm or later) and other Debian systems.

The package carries the wheel and a systemd service. On install it creates /opt/<slug>/venv,
installs the wheel with its dependencies from PyPI (piwheels on a Pi), writes a token to
/etc/<slug>.env and starts the service. Pure Python, so one package fits 32- and 64-bit Pis.

    python -m pip wheel . --no-deps -w dist
    python packaging/raspberry-pi/build_deb.py

Runs on Windows or Linux (writes the ar/tar format itself, no dpkg needed).
"""

from __future__ import annotations

import gzip
import hashlib
import io
import sys
import tarfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from wirepilot import APP_NAME, APP_SLUG, __version__  # noqa: E402

SLUG = APP_SLUG
PREFIX = f"/opt/{SLUG}"
NOW = int(time.time())

CONTROL = f"""Package: {SLUG}
Version: {__version__}
Architecture: all
Maintainer: Arwic <noreply@github.com>
Depends: python3 (>= 3.10), python3-venv, python3-pip
Recommends: can-utils, i2c-tools
Section: electronics
Priority: optional
Homepage: https://github.com/rivverok/{SLUG}
Description: {APP_NAME}: AI-driven terminal for serial, CAN, I2C and Ethernet devices
 Communications terminal, protocol stacks (Modbus, CIP/EtherNet/IP, S7, DNP3,
 CANopen, J1939 and more), diagnostics and a device library, with an MCP server
 so an AI client on another computer can drive the adapters plugged into this one.
 Runs as the systemd service {SLUG}; web terminal and MCP on port 8765 with a token.
"""

SERVICE = f"""[Unit]
Description={APP_NAME} (MCP server and web terminal)
After=network-online.target
Wants=network-online.target

[Service]
User={SLUG}
EnvironmentFile=/etc/{SLUG}.env
WorkingDirectory={PREFIX}
ExecStart={PREFIX}/venv/bin/{SLUG} serve --host ${{WIREPILOT_HOST}} --port ${{WIREPILOT_PORT}}
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
"""

POSTINST = f"""#!/bin/sh
set -e
PREFIX={PREFIX}
WHEEL=$PREFIX/wheels/{SLUG}-{__version__}-py3-none-any.whl

if [ "$1" = "configure" ]; then
  if ! id -u {SLUG} >/dev/null 2>&1; then
    useradd --system --home-dir "$PREFIX" --no-create-home --shell /usr/sbin/nologin {SLUG}
  fi
  for g in dialout i2c spi gpio; do
    if getent group "$g" >/dev/null; then usermod -aG "$g" {SLUG}; fi
  done

  echo "Installing {APP_NAME} and its Python dependencies (needs internet, takes a few minutes on a Pi)..."
  if [ ! -x "$PREFIX/venv/bin/python" ]; then
    python3 -m venv "$PREFIX/venv"
  fi
  "$PREFIX/venv/bin/pip" install --quiet --disable-pip-version-check --upgrade pip
  "$PREFIX/venv/bin/pip" install --quiet --disable-pip-version-check --force-reinstall --no-deps "$WHEEL"
  "$PREFIX/venv/bin/pip" install --quiet --disable-pip-version-check "$WHEEL[can,i2c,opcua]"
  "$PREFIX/venv/bin/pip" install --quiet --disable-pip-version-check spidev || echo "spidev not installed (only needed for SPI)"
  ln -sf "$PREFIX/venv/bin/{SLUG}" /usr/bin/{SLUG}
  mkdir -p "$PREFIX/captures"
  chown -R {SLUG}:{SLUG} "$PREFIX/captures"

  if [ ! -f /etc/{SLUG}.env ]; then
    TOKEN=$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')
    printf 'WIREPILOT_TOKEN=%s\\nWIREPILOT_PORT=8765\\nWIREPILOT_HOST=0.0.0.0\\n' "$TOKEN" > /etc/{SLUG}.env
    chown root:{SLUG} /etc/{SLUG}.env
    chmod 640 /etc/{SLUG}.env
  fi

  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl enable {SLUG}.service >/dev/null 2>&1 || true
    systemctl restart {SLUG}.service || true
  fi

  . /etc/{SLUG}.env
  if [ "$WIREPILOT_HOST" = "0.0.0.0" ]; then IP=$(hostname -I 2>/dev/null | awk '{{print $1}}'); else IP=$WIREPILOT_HOST; fi
  echo
  echo "{APP_NAME} is running as the service {SLUG}."
  echo "  MCP endpoint : http://${{IP:-<pi-address>}}:$WIREPILOT_PORT/mcp"
  echo "  Token        : $WIREPILOT_TOKEN   (in /etc/{SLUG}.env)"
  echo "  Web terminal : http://${{IP:-<pi-address>}}:$WIREPILOT_PORT/?token=$WIREPILOT_TOKEN"
  echo "  Claude Code  : claude mcp add --transport http {SLUG} http://${{IP:-<pi-address>}}:$WIREPILOT_PORT/mcp --header \\"Authorization: Bearer $WIREPILOT_TOKEN\\""
  echo "  Logs         : journalctl -u {SLUG} -f"
  echo "Turn on the serial port, I2C and SPI with raspi-config as needed. CAN HAT: /usr/share/{SLUG}/can0.service"
fi
exit 0
"""

PRERM = f"""#!/bin/sh
set -e
if [ "$1" = "remove" ] && [ -d /run/systemd/system ]; then
  systemctl stop {SLUG}.service || true
  systemctl disable {SLUG}.service >/dev/null 2>&1 || true
fi
exit 0
"""

POSTRM = f"""#!/bin/sh
set -e
case "$1" in
  remove)
    rm -f /usr/bin/{SLUG}
    rm -rf {PREFIX}/venv
    ;;
  purge)
    rm -f /usr/bin/{SLUG} /etc/{SLUG}.env
    rm -rf {PREFIX}
    if id -u {SLUG} >/dev/null 2>&1; then userdel {SLUG} || true; fi
    ;;
esac
if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
exit 0
"""

COPYRIGHT = f"""Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: {APP_NAME}
Source: https://github.com/rivverok/{SLUG}

Files: *
Copyright: 2026 Arwic
License: MIT
"""


def _add(tar: tarfile.TarFile, name: str, data: bytes | None, mode: int) -> None:
    info = tarfile.TarInfo(name)
    info.mtime = NOW
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    info.mode = mode
    if data is None:
        info.type = tarfile.DIRTYPE
        tar.addfile(info)
    else:
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))


def _tar_gz(entries: list[tuple[str, bytes | None, int]]) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for name, data, mode in entries:
            _add(tar, name, data, mode)
    return gzip.compress(raw.getvalue(), mtime=NOW)


def _ar(members: list[tuple[str, bytes]]) -> bytes:
    out = bytearray(b"!<arch>\n")
    for name, data in members:
        header = f"{name:<16}{NOW:<12}{0:<6}{0:<6}{0o100644:<8o}{len(data):<10}`\n".encode()
        assert len(header) == 60
        out += header + data
        if len(data) % 2:
            out += b"\n"
    return bytes(out)


def main() -> None:
    dist = ROOT / "dist"
    wheel = dist / f"{SLUG}-{__version__}-py3-none-any.whl"
    if not wheel.exists():
        sys.exit(f"missing {wheel}: run  python -m pip wheel . --no-deps -w dist  first")
    files: dict[str, tuple[bytes, int]] = {
        f"{PREFIX}/wheels/{wheel.name}": (wheel.read_bytes(), 0o644),
        f"/lib/systemd/system/{SLUG}.service": (SERVICE.encode(), 0o644),
        f"/usr/share/{SLUG}/can0.service": ((ROOT / "deploy" / "raspberry-pi" / "can0.service").read_bytes(), 0o644),
        f"/usr/share/doc/{SLUG}/copyright": (COPYRIGHT.encode(), 0o644),
    }
    dirs: set[str] = set()
    for path in files:
        parts = path.strip("/").split("/")[:-1]
        for i in range(1, len(parts) + 1):
            dirs.add("/".join(parts[:i]))
    data_entries: list[tuple[str, bytes | None, int]] = [("./", None, 0o755)]
    data_entries += [(f"./{d}/", None, 0o755) for d in sorted(dirs)]
    data_entries += [(f".{p}", d, m) for p, (d, m) in sorted(files.items())]

    md5sums = "".join(f"{hashlib.md5(d).hexdigest()}  {p.lstrip('/')}\n" for p, (d, _m) in sorted(files.items()))
    size_kb = sum(len(d) for d, _m in files.values()) // 1024 + 1
    control = CONTROL.replace("Section:", f"Installed-Size: {size_kb}\nSection:")
    control_entries: list[tuple[str, bytes | None, int]] = [
        ("./", None, 0o755),
        ("./control", control.encode(), 0o644),
        ("./md5sums", md5sums.encode(), 0o644),
        ("./postinst", POSTINST.encode(), 0o755),
        ("./prerm", PRERM.encode(), 0o755),
        ("./postrm", POSTRM.encode(), 0o755),
    ]
    deb = _ar([("debian-binary", b"2.0\n"), ("control.tar.gz", _tar_gz(control_entries)), ("data.tar.gz", _tar_gz(data_entries))])
    out = dist / f"{SLUG}_{__version__}_all.deb"
    out.write_bytes(deb)
    print(f"wrote {out} ({len(deb) // 1024} KB)")


if __name__ == "__main__":
    main()
