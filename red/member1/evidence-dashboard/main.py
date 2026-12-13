#!/usr/bin/env python3
"""
CyberSentinel AI - Red Team Member 1
======================================
Single entry point. Run:

    python main.py

This will:
  1. Start the local dashboard server.
  2. Open your browser to it automatically.

From the dashboard you can launch any authorized scenario, watch its
logs stream in live, inspect and export past runs, and rebuild/download
the consolidated feature dataset for handoff to Member 2's recommender
model - no further commands needed.
"""

import os
import sqlite3
import sys
import threading
import webbrowser

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

HOST = "127.0.0.1"
PORT = 5050


def main():
    try:
        from core.handoff import initialize_audit
        from dashboard.app import create_app
        from werkzeug.serving import make_server
    except ModuleNotFoundError as error:
        raise SystemExit(f"Missing dependency {error.name!r}. Run python -m pip install -r requirements.txt.") from error

    try:
        initialize_audit()
    except (OSError, sqlite3.Error) as error:
        raise SystemExit(f"Could not initialize data/evidence_audit.sqlite3: {error}") from error

    url = f"http://{HOST}:{PORT}/"
    with make_server(HOST, PORT, create_app(), threaded=True) as server:
        print(f"[CyberSentinel AI] Dashboard running at {url}", flush=True)
        print("[CyberSentinel AI] Press Ctrl+C to stop.", flush=True)
        if os.environ.get("CYBERSENTINEL_NO_BROWSER") != "1":
            threading.Thread(target=webbrowser.open, args=(url,), daemon=True).start()
        server.serve_forever()


if __name__ == "__main__":
    main()
