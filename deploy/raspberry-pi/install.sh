#!/usr/bin/env bash
# Install WirePilot on a Raspberry Pi (Raspberry Pi OS Bookworm or later) as a systemd service.
#   sudo ./install.sh                 install from this checkout
#   sudo ./install.sh --port 8765     choose the HTTP port
# Not yet run on real hardware: report problems in the repository's issues.
set -euo pipefail

PORT=8765
while [[ $# -gt 0 ]]; do
  case "$1" in
    --port) PORT="$2"; shift 2 ;;
    *) echo "unknown option $1"; exit 1 ;;
  esac
done

SRC="$(cd "$(dirname "$0")/../.." && pwd)"
PREFIX=/opt/wirepilot
USER_NAME=wirepilot

apt-get update
apt-get install -y python3-venv python3-dev can-utils i2c-tools

id -u "$USER_NAME" >/dev/null 2>&1 || useradd --system --home "$PREFIX" --shell /usr/sbin/nologin "$USER_NAME"
for g in dialout i2c spi gpio; do getent group "$g" >/dev/null && usermod -aG "$g" "$USER_NAME"; done

python3 -m venv "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install --upgrade pip
"$PREFIX/venv/bin/pip" install "$SRC[all]" spidev
mkdir -p "$PREFIX/captures"
chown -R "$USER_NAME:$USER_NAME" "$PREFIX"

if [[ ! -f /etc/wirepilot.env ]]; then
  TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
  printf 'WIREPILOT_TOKEN=%s\nWIREPILOT_PORT=%s\n' "$TOKEN" "$PORT" > /etc/wirepilot.env
  chmod 600 /etc/wirepilot.env
  echo "Generated token in /etc/wirepilot.env"
fi

install -m 644 "$SRC/deploy/raspberry-pi/wirepilot.service" /etc/systemd/system/wirepilot.service
systemctl daemon-reload
systemctl enable --now wirepilot.service

# shellcheck disable=SC1091
source /etc/wirepilot.env
IP="$(hostname -I | awk '{print $1}')"
echo
echo "WirePilot is running."
echo "  MCP endpoint : http://$IP:$WIREPILOT_PORT/mcp   (header Authorization: Bearer $WIREPILOT_TOKEN)"
echo "  Web terminal : http://$IP:$WIREPILOT_PORT/?token=$WIREPILOT_TOKEN"
echo "  Logs         : journalctl -u wirepilot -f"
echo
echo "Enable interfaces as needed with raspi-config (Serial port hardware on / console off, I2C, SPI)."
echo "CAN HAT: see docs/raspberry-pi.md for the dtoverlay line and deploy/raspberry-pi/can0.service."
