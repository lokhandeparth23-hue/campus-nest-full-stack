@echo off
pip install -r requirements.txt
start "" chrome "http://127.0.0.1:8000"
uvicorn server:app --host 127.0.0.1 --port 8000
