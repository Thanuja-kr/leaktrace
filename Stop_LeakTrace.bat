@echo off
cd /d "%~dp0"
if exist runtime\desktop.active copy /y runtime\desktop.active runtime\desktop.stop >nul
