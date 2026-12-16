@echo off
setlocal
cd /d "%~dp0"
for %%V in (.venv312 .venv-demo .venv) do (
 if exist "%%V\Scripts\pythonw.exe" (
  findstr /i "msys" "%%V\pyvenv.cfg" >nul
  if errorlevel 1 if not errorlevel 2 (
   "%%V\Scripts\python.exe" LeakTrace_Desktop.py --check >nul 2>&1
   if not errorlevel 1 (
    start "" "%%V\Scripts\pythonw.exe" "%CD%\LeakTrace_Desktop.py"
    exit /b 0
   )
  )
 )
)
echo No compatible environment found. Run Setup_LeakTrace.bat and check Edge or Chrome.
pause
exit /b 1
