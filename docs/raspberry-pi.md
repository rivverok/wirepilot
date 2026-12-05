# Raspberry Pi

The Pi runs `wirepilot serve` next to the equipment. USB adapters plug into the Pi; HATs add CAN and RS-485; the header gives I2C, SPI and a UART. The AI on the PC connects to `http://<pi>:8765/mcp`.

The package was installed and tested on Ubuntu 22.04 (Debian-based, systemd, Python 3.10): service start, token check, MCP from another machine, and a clean purge. It has not yet run on a Pi; correct this page once it has.

## Install (package)

Raspberry Pi OS Bookworm or later (Python 3.11), 32- or 64-bit. The Pi needs internet during install: the package installs its Python dependencies from piwheels/PyPI.

```
wget https://github.com/rivverok/wirepilot/releases/download/v0.2.0/wirepilot_0.2.0_all.deb
sudo apt install ./wirepilot_0.2.0_all.deb
```

The package creates a `wirepilot` system user (in the dialout, i2c, spi and gpio groups), a venv in `/opt/wirepilot/venv`, a random token in `/etc/wirepilot.env`, and the `wirepilot` systemd service, which starts at boot. At the end it prints the MCP URL, the token and the `claude mcp add` line for the PC.

| Task | Command |
|---|---|
| Logs | `journalctl -u wirepilot -f` |
| Restart | `sudo systemctl restart wirepilot` |
| Token, port | `sudo cat /etc/wirepilot.env` (edit, then restart) |
| Update | install the newer `.deb` the same way; the token is kept |
| Remove | `sudo apt remove wirepilot`, or `sudo apt purge wirepilot` to also delete the token, captures and user |

## Install (from a checkout)

```
git clone https://github.com/rivverok/wirepilot && cd wirepilot
sudo deploy/raspberry-pi/install.sh
```

Same result as the package, installed from the source tree. Update with `git pull && sudo /opt/wirepilot/venv/bin/pip install ".[all]" && sudo systemctl restart wirepilot`.

## Interfaces

| Interface | Setup |
|---|---|
| USB serial adapters | Work as soon as they are plugged in: `/dev/ttyUSB0` (FTDI, CH340, PL2303, CP210x) or `/dev/ttyACM0` (CH343, CDC). `list_ports` names them. |
| On-board UART | `raspi-config` > Interface Options > Serial Port: login shell No, hardware Yes. Port `/dev/serial0` (GPIO14 TX pin 8, GPIO15 RX pin 10, 3.3 V). |
| I2C | `raspi-config` > Interface Options > I2C. Bus 1 on pins 3 (SDA) and 5 (SCL). `i2c_scan`. |
| SPI | `raspi-config` > Interface Options > SPI. `/dev/spidev0.0`, `/dev/spidev0.1`. `spi_transfer`. |
| USB CAN adapters | PCAN-USB and candleLight/CANable appear as `can0` with in-kernel drivers. Bring up: `sudo ip link set can0 up type can bitrate 500000`. |
| MCP2515 CAN HAT | In `/boot/firmware/config.txt`: `dtparam=spi=on` and `dtoverlay=mcp2515-can0,oscillator=12000000,interrupt=25,spimaxfrequency=2000000` (oscillator must match the crystal on the HAT, often 12 or 8 MHz; interrupt pin per HAT). Reboot, then bring up `can0`. |
| can0 at boot | Copy `/usr/share/wirepilot/can0.service` (package) or `deploy/raspberry-pi/can0.service` to `/etc/systemd/system/`, set the bitrate, `sudo systemctl enable --now can0.service`. |

## Connecting the Pi to the PC

| Setup | How |
|---|---|
| Same LAN | Use the Pi's IP or `raspberrypi.local`. |
| Direct Ethernet cable | Both ends fall back to link-local addresses (169.254.x.x) after about a minute; `raspberrypi.local` resolves over mDNS. Or give both static addresses in the same subnet. |
| Field laptop without a network | Pi 4/5 can run USB gadget Ethernet over the USB-C port; this needs extra setup and is not scripted yet. |

## Security

`--host 0.0.0.0` exposes the ports to anyone who can reach the Pi. Always keep the token set (the installer does). The token is required on `/mcp` and `/api/*`; the static page at `/` asks for it through `?token=` in the URL. Run it on a trusted network only: there is no TLS. For remote access use a VPN (WireGuard, Tailscale) rather than opening the port.
