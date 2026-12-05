# Builds every release file into dist\ (run on Windows from the repository root):
#   <slug>-setup-<version>.exe   Windows installer (per user, no admin rights)   needs Inno Setup 6
#   <slug>_<version>_all.deb     Raspberry Pi OS / Debian package
#   <slug>-<version>-py3-none-any.whl   Python wheel
#   powershell -ExecutionPolicy Bypass -File packaging\build.ps1
$ErrorActionPreference = "Stop"
$root = Resolve-Path "$PSScriptRoot\.."
Set-Location $root
$py = if (Test-Path ".venv\Scripts\python.exe") { ".venv\Scripts\python.exe" } else { "python" }

& $py -m pip install -q -e ".[all,dev]"
$meta = & $py -c "import wirepilot; print(wirepilot.APP_NAME); print(wirepilot.APP_SLUG); print(wirepilot.__version__)"
$name, $slug, $version = $meta
if (Test-Path dist) { Remove-Item -Recurse -Force dist }

# Wheel and Raspberry Pi package
& $py -m pip wheel . --no-deps -q -w dist
& $py packaging\raspberry-pi\build_deb.py
if ($LASTEXITCODE -ne 0) { throw "deb build failed" }

# Windows app
& $py packaging\make_icon.py
& $py -m PyInstaller --noconfirm --clean --distpath dist --workpath build packaging\windows\app.spec
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed" }
& "dist\$name\$slug-cli.exe" --version
if ($LASTEXITCODE -ne 0) { throw "built CLI did not run" }

$iscc = @("$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe", "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:ProgramFiles\Inno Setup 6\ISCC.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($iscc) {
    & $iscc /Q "/DAppName=$name" "/DAppSlug=$slug" "/DAppVersion=$version" "/DSourceDir=$root\dist\$name" packaging\windows\installer.iss
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed" }
} else {
    Compress-Archive -Force -Path "dist\$name" -DestinationPath "dist\$slug-windows-$version.zip"
    Write-Host "Inno Setup 6 not found (winget install JRSoftware.InnoSetup); wrote a zip instead of the installer"
}
Get-ChildItem dist -File | Format-Table Name, Length
