@echo off
setlocal
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
  echo Python 3.10 or newer is required: https://www.python.org/downloads/
  pause
  exit /b 1
)

echo [PII Shield EN] Starting the local de-identification server...
python server.py --open
if errorlevel 1 pause
