@echo off
REM Starts the CloakTrace-AI / AntiGravity FastAPI SOC Engine & 3D Dashboard on port 8001 (Windows)
setlocal
set SCRIPT_DIR=%~dp0
cd /d "%SCRIPT_DIR%ai_engine"
if exist "%SCRIPT_DIR%.venv\Scripts\uvicorn.exe" (
    "%SCRIPT_DIR%.venv\Scripts\uvicorn.exe" main:app --host 127.0.0.1 --port 8001 %*
) else (
    python -m uvicorn main:app --host 127.0.0.1 --port 8001 %*
)
