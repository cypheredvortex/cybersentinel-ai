"""Build, verify and record versioned evidence packages."""

import csv
import io
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from uuid import uuid4
from zipfile import BadZipFile, ZIP_DEFLATED, ZipFile

from core import log_collector
from core.evidence import EVENT_FIELDS, EXPERIMENT_FIELDS, OUTCOMES, VERSION
from core.schema import FeatureVector, SCHEMA_VERSION

CATALOG = {
    "baseline": {
        "name": "Benign baseline traffic",
        "objective": "Establish reference outcomes for ordinary connections.",
        "hypothesis": "The reference trace contains successful connections.",
        "expected_event_type": "connection",
        "expected_observations": "Successful connection observations.",
        "limitations": "Timing reflects the local disposable service and host.",
    },
    "recon": {
        "name": "Controlled local reconnaissance",
        "objective": "Document the endpoint and outcome diversity in recorded probe events.",
        "hypothesis": "The trace shows observations across multiple destination ports.",
        "expected_event_type": "port_probe",
        "expected_observations": "TCP port observations with recorded outcomes.",
        "limitations": "Socket observations do not identify service banners or versions.",
    },
    "auth_failure": {
        "name": "Simulated authentication failures",
        "objective": "Characterize authentication-denial observations in the disposable service.",
        "hypothesis": "The trace contains failed authentication observations.",
        "expected_event_type": "login_attempt",
        "expected_observations": "Authentication events with the recorded outcomes.",
        "limitations": "Observations describe a toy protocol and disposable credentials.",
    },
}
for spec in CATALOG.values():
    spec.update(target_requirement="Built-in disposable service on 127.0.0.1",
                collector="Python application socket instrumentation",
                parameter="Event count requested at launch. Legacy evidence omits the request value.",
                restriction="Fixed IPv4 loopback address. Evidence processing makes no target connections.")

ANALYTICAL_FIELDS = {"experiment_id": "identifier", "scenario_id": "observed scenario",
                     "n_events": "integer", **{key: "number" for key in FeatureVector.FEATURE_ORDER}}
SCHEMA = {"schema_version": VERSION, "source_schema_version": SCHEMA_VERSION,
          "events": EVENT_FIELDS, "experiments": EXPERIMENT_FIELDS, "analytical": ANALYTICAL_FIELDS,
          "scenarios": list(CATALOG), "outcomes": sorted(OUTCOMES),
          "nulls": "JSON null and blank CSV fields", "time_zone": "UTC",
          "relationships": {"events.experiment_id": "experiments.experiment_id",
                            "analytical.experiment_id": "experiments.experiment_id"}}


def now():
    return datetime.now(timezone.utc).isoformat()


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=True, indent=2, allow_nan=False) + "\n").encode("utf-8")


def _csv_bytes(fields, rows):
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=list(fields))
    writer.writeheader()
    for row in rows:
        values = {key: row[key] for key in fields}
        for key, value in values.items():
            if isinstance(value, list):
                values[key] = json.dumps(value)
            elif isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
                values[key] = "'" + value
        writer.writerow(values)
    return buffer.getvalue().encode("utf-8")


def report_document(result, run_id):
    report = result["reports"][run_id]
    return {"schema_version": VERSION, **report, "scenario_definition": CATALOG.get(report["scenario_id"]),
            "validation_issues": [issue for issue in result["quality"]["issues"]
                                  if issue["experiment_id"] == run_id],
            "reproducibility": "Validate the retained collector JSON with the stated source schema. "
                               "Use approved_configuration for launch settings when available."}


def build_package(result):
    events = result["events"]
    reports = result["reports"]
    files = {
        **result["raw"],
        "events.jsonl": b"".join((json.dumps(event, allow_nan=False) + "\n").encode("utf-8") for event in events),
        "events.csv": _csv_bytes(EVENT_FIELDS, events),
        "experiments.csv": _csv_bytes(EXPERIMENT_FIELDS, reports.values()),
        "analytical.csv": _csv_bytes(ANALYTICAL_FIELDS, result["analytics"]),
        "scenarios.json": json_bytes(CATALOG), "schema.json": json_bytes(SCHEMA),
        "quality.json": json_bytes(result["quality"]),
    }
    for run_id, report in reports.items():
        files[report["report_path"]] = json_bytes(report_document(result, run_id))
    manifest = {"schema_version": VERSION, "export_id": uuid4().hex, "exported_at": now(),
                "provenance": "archived collector logs",
                "experiment_ids": list(reports),
                "counts": {key: result["quality"][key] for key in
                           ("experiments", "observed_events", "valid_events", "invalid_events", "analytical_records")},
                "files": {name: sha256(data).hexdigest() for name, data in sorted(files.items())}}
    buffer = io.BytesIO()
    with ZipFile(buffer, "w", compression=ZIP_DEFLATED) as archive:
        for name, data in sorted(files.items()):
            archive.writestr(name, data)
        archive.writestr("manifest.json", json_bytes(manifest))
    buffer.seek(0)
    verify_package(buffer)
    buffer.seek(0)
    return buffer, manifest


def verify_package(source):
    """Check each member against its manifest without extracting files."""
    try:
        with ZipFile(source) as archive:
            names = archive.namelist()
            if len(names) != len(set(names)):
                raise ValueError("Duplicate archive paths")
            manifest = json.loads(archive.read("manifest.json"))
            declared = manifest["files"]
            payload_names = set(names) - {"manifest.json"}
            if not isinstance(declared, dict) or set(declared) != payload_names:
                raise ValueError("Archive members differ from manifest")
            if not {"events.jsonl", "events.csv", "experiments.csv", "analytical.csv", "scenarios.json",
                    "schema.json", "quality.json"} <= payload_names or manifest.get("schema_version") != VERSION:
                raise ValueError("Unexpected package format")
            if not isinstance(manifest.get("export_id"), str):
                raise ValueError("Manifest has no export ID")
            for name, expected in declared.items():
                if "\\" in name or any(part in ("", ".", "..") for part in name.split("/")) or ":" in name:
                    raise ValueError(f"Unsafe archive path {name!r}")
                digest = sha256()
                with archive.open(name) as member:
                    for chunk in iter(lambda: member.read(1024 * 1024), b""):
                        digest.update(chunk)
                if digest.hexdigest() != expected:
                    raise ValueError(f"SHA-256 mismatch for {name}")
    except (BadZipFile, KeyError, TypeError, RuntimeError, NotImplementedError, RecursionError) as error:
        raise ValueError("Invalid evidence archive or manifest") from error
    return manifest


def _audit_connection():
    root = Path(log_collector.LOGS_DIR).parent
    root.mkdir(parents=True, exist_ok=True)
    database = sqlite3.connect(root / "evidence_audit.sqlite3")
    try:
        database.execute("""CREATE TABLE IF NOT EXISTS evidence_audit (
            id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, operation TEXT NOT NULL,
            result TEXT NOT NULL, details TEXT NOT NULL)""")
    except sqlite3.Error:
        database.close()
        raise
    return database


def record_operation(operation, result, details):
    with closing(_audit_connection()) as database, database:
        cursor = database.execute(
            "INSERT INTO evidence_audit (timestamp, operation, result, details) VALUES (?, ?, ?, ?)",
            (now(), operation, result, json.dumps(details)),
        )
        return cursor.lastrowid


def initialize_audit():
    _audit_connection().close()


def execution_records():
    """Reconstruct persisted execution facts from lifecycle audit entries."""
    with closing(_audit_connection()) as database:
        entries = database.execute("""SELECT timestamp, result, details FROM evidence_audit
            WHERE operation = 'Execution lifecycle' ORDER BY id""").fetchall()
    records = {}
    for stamp, stage, payload in entries:
        details = json.loads(payload)
        record = records.setdefault(details.pop("experiment_id"), {})
        if stage == "approved":
            record.update(details, approved_at=stamp)
        elif stage == "started":
            record["started_at"] = stamp
        elif stage in {"complete", "error"}:
            record.update(ended_at=stamp, execution_outcome=stage, **details)
    return records


def history():
    with closing(_audit_connection()) as database:
        entries = database.execute("""SELECT id, timestamp, operation, result, details
            FROM evidence_audit ORDER BY id DESC LIMIT 20""").fetchall()
    return [{"id": entry_id, "timestamp": stamp, "operation": operation, "result": result,
             "details": json.loads(details)} for entry_id, stamp, operation, result, details in entries]


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Verify a CyberSentinel evidence ZIP")
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    try:
        verified = verify_package(args.archive)
    except (ValueError, OSError) as error:
        parser.exit(1, f"Verification failed: {error}\n")
    print(f"Verified {len(verified['files'])} files for export {verified['export_id']}")
