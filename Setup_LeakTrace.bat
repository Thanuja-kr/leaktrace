@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%CD%\Create_Desktop_Shortcut.ps1"
if not errorlevel 1 goto done
if not exist ".venv-demo\Scripts\python.exe" (
 py -3.12 -m venv .venv-demo || goto failed
)
findstr /i "msys" ".venv-demo\pyvenv.cfg" >nul && goto failed
".venv-demo\Scripts\python.exe" -m pip install -r requirements.txt || goto failed
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%CD%\Create_Desktop_Shortcut.ps1" || goto failed
:done
echo Open LeakTrace from the desktop shortcut or use Run_LeakTrace_Demo.bat.
pause
exit /b 0
:failed
echo Setup failed. Check Windows Python 3.12, Edge or Chrome, and the dependency output above.
pause
exit /b 1
