#!/usr/bin/env bash
# Starts the AntiGravity FastAPI AI SOC Engine & 3D Dashboard on port 8001 (required by the Chrome Extension)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR/ai_engine" || exit 1
"$SCRIPT_DIR/.venv/bin/uvicorn" main:app --host 127.0.0.1 --port 8001 "$@"
