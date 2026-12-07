@echo off
cd /d "%~dp0"
where py >nul 2>&1
if %errorlevel%==0 (
  start "Wellcare Clinic Server" cmd /k py server.py
) else (
  start "Wellcare Clinic Server" cmd /k python server.py
)
timeout /t 2 /nobreak >nul
start "" http://localhost:8000