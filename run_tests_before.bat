@echo off
setlocal
cd /d "%~dp0"
set "CYBERRANGE_APP_PATH=%~dp0app before.py"

if not exist "%CYBERRANGE_APP_PATH%" (
  echo Baseline file not found: "%CYBERRANGE_APP_PATH%"
  exit /b 1
)

call "%~dp0run_tests.bat" %*
exit /b %ERRORLEVEL%
