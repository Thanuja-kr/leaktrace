@echo off
setlocal
cd /d "%~dp0.."
for %%V in (.venv312 .venv-demo) do (
 if exist "%%V\Scripts\python.exe" (
  "%%V\Scripts\python.exe" lab\run.py
  pause
  exit /b
 )
)
echo Run Setup_LeakTrace.bat first.
pause
