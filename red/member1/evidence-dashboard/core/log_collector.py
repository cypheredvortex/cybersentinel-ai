"""
CyberSentinel AI - Log collector
=================================
Receives LogEvent objects from scenario generators and persists them,
per run, as both CSV and JSON (ground truth kept, but feature
extraction never reads the 'label' column - see feature_extractor.py).
"""

import csv
import json
import os
import tempfile
import threading
import time
from pathlib import Path
from typing import List

from core.schema import LogEvent, SCHEMA_VERSION

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOGS_DIR = os.path.join(BASE_DIR, "data", "logs")
EXPORTS_DIR = os.path.join(BASE_DIR, "data", "exports")

_lock = threading.Lock()


def write_export_csv(file, events):
    writer = csv.DictWriter(file, fieldnames=list(LogEvent.__dataclass_fields__))
    writer.writeheader()
    writer.writerows(events)


def write_export_json(file, run_id, events):
    json.dump({"run_id": run_id, "schema_version": SCHEMA_VERSION, "events": events}, file, indent=2)


class LogCollector:
    def __init__(self, run_id: str):
        self.run_id = run_id
        os.makedirs(LOGS_DIR, exist_ok=True)
        os.makedirs(EXPORTS_DIR, exist_ok=True)
        self.csv_path = os.path.join(LOGS_DIR, f"{run_id}.csv")
        self.json_path = os.path.join(LOGS_DIR, f"{run_id}.json")
        self._fields = list(LogEvent.__dataclass_fields__.keys())
        self._events: List[dict] = []
        if os.path.exists(self.json_path):
            # Re-opening a collector for a run that already has logs on disk
            # (e.g. the export endpoint) - load them so export/all_events
            # reflect the full run, not an empty in-memory buffer.
            self._events = load_run_events(run_id)
        if not os.path.exists(self.csv_path):
            with open(self.csv_path, "w", newline="") as f:
                csv.DictWriter(f, fieldnames=self._fields).writeheader()

    def write(self, event: LogEvent):
        d = event.to_dict()
        with _lock:
            # Keep the preceding committed JSON available if serialization or replacement fails.
            staged = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=LOGS_DIR,
                                                 prefix=".collector-", suffix=".tmp", delete=False)
            staged_path = Path(staged.name)
            try:
                with staged:
                    json.dump({"run_id": self.run_id, "schema_version": SCHEMA_VERSION,
                               "events": [*self._events, d]}, staged, indent=2)
                for attempt in range(4):
                    try:
                        os.replace(staged_path, self.json_path)
                        break
                    except PermissionError as error:
                        if getattr(error, "winerror", None) not in (5, 32) or attempt == 3:
                            raise
                        # A short-lived Windows file handle can block replacement.
                        time.sleep(0.025 * (attempt + 1))
            finally:
                staged_path.unlink(missing_ok=True)
            self._events.append(d)
            with open(self.csv_path, "a", newline="") as f:
                csv.DictWriter(f, fieldnames=self._fields).writerow(d)
        return d

    def all_events(self) -> List[dict]:
        with _lock:
            return list(self._events)

    def export_csv(self, dest_name: str = None) -> str:
        dest = os.path.join(EXPORTS_DIR, dest_name or f"{self.run_id}_export.csv")
        with _lock:
            with open(dest, "w", newline="") as f:
                write_export_csv(f, self._events)
        return dest

    def export_json(self, dest_name: str = None) -> str:
        dest = os.path.join(EXPORTS_DIR, dest_name or f"{self.run_id}_export.json")
        with _lock:
            with open(dest, "w") as f:
                write_export_json(f, self.run_id, self._events)
        return dest


def list_runs():
    """List all run_ids that have logs on disk."""
    if not os.path.isdir(LOGS_DIR):
        return []
    return sorted(
        fn[:-5] for fn in os.listdir(LOGS_DIR) if fn.endswith(".json")
    )


def snapshot_logs(exclude):
    """Read original evidence bytes while the collector is between writes."""
    snapshots = {}
    with _lock:
        root = Path(LOGS_DIR)
        run_ids = {path.stem for path in root.glob("*")
                   if path.suffix in {".json", ".csv"}}
        for run_id in sorted(run_ids - exclude):
            files, errors = {}, []
            for suffix in (".json", ".csv"):
                path = root / f"{run_id}{suffix}"
                if not path.exists():
                    continue
                if path.is_symlink() or not path.is_file():
                    errors.append(f"{suffix} evidence is not a regular local file")
                    continue
                try:
                    files[suffix] = path.read_bytes()
                except OSError:
                    errors.append(f"{suffix} evidence could not be read")
            snapshots[run_id] = (files, errors)
    return snapshots


def load_run_events(run_id: str) -> List[dict]:
    path = os.path.join(LOGS_DIR, f"{run_id}.json")
    with _lock:
        if not os.path.exists(path):
            return []
        with open(path) as f:
            envelope = json.load(f)
        if not isinstance(envelope, dict) or not isinstance(envelope.get("events"), list):
            raise ValueError("Expected a saved run with an event list")
        return envelope["events"]
