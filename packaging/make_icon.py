"""Write packaging/icon.ico and packaging/icon.png from the icon the tray draws."""

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from wirepilot.app.tray import make_icon  # noqa: E402

img = make_icon(256)
img.save(HERE / "icon.png")
img.save(HERE / "icon.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
print("wrote", HERE / "icon.ico")
