@echo off
setlocal
cd /d "%~dp0"
node scripts\traceglass.mjs --production
if errorlevel 1 (
  echo.
  echo Traceglass did not start. Read the message above, then press any key.
  pause >nul
)
