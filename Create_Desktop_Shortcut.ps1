$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
foreach ($envName in '.venv312','.venv-demo','.venv') {
    $folder = Join-Path $PSScriptRoot $envName
    if (!(Test-Path "$folder\Scripts\pythonw.exe")) { continue }
    if (Select-String -Path "$folder\pyvenv.cfg" -Pattern 'msys') { continue }
    & "$folder\Scripts\python.exe" LeakTrace_Desktop.py --check
    if ($LASTEXITCODE -ne 0) { continue }
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut((Join-Path ([Environment]::GetFolderPath('Desktop')) 'LeakTrace.lnk'))
    $shortcut.WorkingDirectory = $PSScriptRoot
    $shortcut.TargetPath = "$folder\Scripts\pythonw.exe"
    $shortcut.Arguments = '"' + $PSScriptRoot + '\LeakTrace_Desktop.py"'
    $shortcut.IconLocation = "$PSScriptRoot\frontend\assets\LeakTrace.ico,0"
    $shortcut.Save()
    Write-Host "LeakTrace shortcut ready using $envName"
    exit 0
}
throw 'Check the Python dependencies and install Edge or Chrome.'
