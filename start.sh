#!/usr/bin/env bash
set -e
python3 -m pip install -r requirements.txt >/dev/null 2>&1 || true
echo "Starting Campus Nest on http://127.0.0.1:8000 ..."
(sleep 2 && (open -a "Google Chrome" "http://127.0.0.1:8000" 2>/dev/null || xdg-open "http://127.0.0.1:8000" 2>/dev/null || true)) &
uvicorn server:app --host 127.0.0.1 --port 8000
