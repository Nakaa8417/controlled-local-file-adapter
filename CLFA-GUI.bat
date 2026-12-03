@echo off
setlocal
cd /d "%~dp0"
set "PYTHONPATH=%~dp0src"

where py >nul 2>nul
if %errorlevel%==0 (
  py -3 -m clfa.gui
) else (
  python -m clfa.gui
)

if errorlevel 1 (
  echo.
  echo CLFA could not start. Python 3.10 or newer is required.
  pause
)
endlocal

