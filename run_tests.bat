@echo off
setlocal
cd /d "%~dp0"

if exist ".venv\Scripts\python.exe" goto use_venv
if exist "%LOCALAPPDATA%\Microsoft\WindowsApps\python3.12.exe" goto use_python312
where py >nul 2>&1
if not errorlevel 1 goto use_py
where python >nul 2>&1
if not errorlevel 1 goto use_python

echo Python was not found. Create a .venv or install Python 3.10+.
exit /b 1

:use_venv
".venv\Scripts\python.exe" -m pytest -q %*
goto finish

:use_python312
"%LOCALAPPDATA%\Microsoft\WindowsApps\python3.12.exe" -m pytest -q %*
goto finish

:use_py
py -m pytest -q %*
goto finish

:use_python
python -m pytest -q %*

:finish
exit /b %ERRORLEVEL%
