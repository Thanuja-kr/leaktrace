# Build a windowed launcher. The V1 environment and records remain in the project.
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$build = Join-Path $PSScriptRoot 'build\launcher'
if (!(Test-Path "$build\Scripts\python.exe")) {
    & .\.venv312\Scripts\python.exe -m venv $build
    if ($LASTEXITCODE) { throw 'Cannot initialize the build environment.' }
}
& "$build\Scripts\python.exe" -m pip install pyinstaller
if ($LASTEXITCODE) { throw 'PyInstaller installation failed.' }
& "$build\Scripts\python.exe" -m PyInstaller --onefile --windowed --name LeakTrace --specpath build --workpath build\work --distpath dist --icon "$PSScriptRoot\frontend\assets\LeakTrace.ico" "$PSScriptRoot\Desktop_Bootstrap.py"
if ($LASTEXITCODE) { throw 'Build failed.' }
