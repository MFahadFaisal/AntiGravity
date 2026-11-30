#!/usr/bin/env bash
# Wrapper to launch Streamlit dashboard from any working directory
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR/antigravity_forensic_guard" || exit 1
"$SCRIPT_DIR/.venv/bin/streamlit" run app/dashboard.py "$@"
