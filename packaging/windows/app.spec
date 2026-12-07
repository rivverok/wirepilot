# PyInstaller spec: builds dist/<AppName>/ with two programs sharing one runtime:
#   <AppName>.exe  the desktop app (tray icon, no console window)
#   <slug>-cli.exe the command line (terminal, `mcp` over stdio for AI clients, scans)
# Build: packaging/build.ps1
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

ROOT = Path(SPECPATH).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from wirepilot import APP_NAME, APP_SLUG  # noqa: E402

PKG = "wirepilot"
hidden = (
    collect_submodules(PKG)
    + collect_submodules("uvicorn")
    + collect_submodules("mcp", filter=lambda n: not n.startswith("mcp.cli"))
    + collect_submodules("serial.tools")
    + ["pystray._win32", "PIL.ImageDraw"]
)
try:
    import can  # noqa: F401

    hidden += collect_submodules("can.interfaces")
except ImportError:
    pass
try:
    import asyncua  # noqa: F401

    hidden += collect_submodules("asyncua")
except ImportError:
    pass

datas = collect_data_files(PKG, includes=["library/**/*.yaml", "web/*.html", "recipes.yaml", "presets.yaml"])
try:
    datas += collect_data_files("asyncua")
except Exception:
    pass

icon = str(ROOT / "packaging" / "icon.ico")
excludes = ["tkinter", "matplotlib", "numpy.tests", "pytest"]

a_app = Analysis([str(ROOT / "packaging" / "entry_app.py")], pathex=[str(ROOT / "src")], hiddenimports=hidden, datas=datas, excludes=excludes)
a_cli = Analysis([str(ROOT / "packaging" / "entry_cli.py")], pathex=[str(ROOT / "src")], hiddenimports=hidden, datas=datas, excludes=excludes)

pyz_app = PYZ(a_app.pure)
pyz_cli = PYZ(a_cli.pure)

exe_app = EXE(pyz_app, a_app.scripts, [], exclude_binaries=True, name=APP_NAME, console=False, icon=icon)
exe_cli = EXE(pyz_cli, a_cli.scripts, [], exclude_binaries=True, name=f"{APP_SLUG}-cli", console=True, icon=icon)  # not APP_SLUG: Windows file names ignore case

coll = COLLECT(exe_app, a_app.binaries, a_app.datas, exe_cli, a_cli.binaries, a_cli.datas, name=APP_NAME)
