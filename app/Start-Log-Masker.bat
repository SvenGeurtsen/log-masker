@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  py -3.12 -m venv .venv || py -3.11 -m venv .venv || goto missing
)
if exist ".venv\ready" goto run
choice /M "Install local models and dependencies online (several GB of disk space)"
if errorlevel 2 goto run
.venv\Scripts\python.exe setup_models.py || echo Incomplete setup. Starting with available models.
:run
.venv\Scripts\python.exe server.py
if errorlevel 1 pause
exit /b
:missing
echo Install Python 3.11 or 3.12 x64 including the Python launcher.
pause
