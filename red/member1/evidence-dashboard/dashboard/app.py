"""
CyberSentinel AI - Dashboard backend (Red Team Member 1)
=========================================================
Scope: launch the lab's authorized attack scenarios, collect and expose
their logs, and build the consolidated feature dataset handed off to
Member 2's recommender model. This service does not train or run any
recommendation model itself - that is Member 2's component.

Routes:
  GET  /                               dashboard page
  GET  /api/scenarios                  list of authorized scenarios
  POST /api/runs                       launch a scenario run (background thread)
  GET  /api/runs                       list past + current runs
  GET  /api/runs/<run_id>              run status, events, computed feature vector
  GET  /api/runs/<run_id>/events       SSE stream of live events as they're generated
  GET  /api/runs/<run_id>/export/<fmt> download CSV/JSON export of one run
  GET  /api/dataset                    status of the consolidated handoff dataset
  POST /api/dataset/rebuild            rebuild the handoff dataset from all run logs
  GET  /api/dataset/export/<fmt>       download the consolidated handoff dataset
"""

import io
import json
import os
import platform
import sqlite3
import threading
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256

from flask import Flask, abort, jsonify, redirect, render_template, request, Response, send_file, url_for

from core.log_collector import LogCollector, list_runs, load_run_events, snapshot_logs, write_export_csv, write_export_json
from core.feature_extractor import extract
from core import dataset_builder, evidence, handoff
from scenarios import REGISTRY
from scenarios.dummy_target import HOST as LAB_TARGET

TEMPLATE_DIR = os.path.join(os.path.dirname(__file__), "templates")
STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")

app = Flask(__name__, template_folder=TEMPLATE_DIR, static_folder=STATIC_DIR)

# In-memory run registry: run_id -> state dict (events also persisted to disk
# via LogCollector, so a restart doesn't lose history).
RUNS = {}
RUNS_LOCK = threading.Lock()
ACTIVE_STATUSES = {"queued", "running", "analyzing"}


def _record_execution(run_id, stage, **details):
    handoff.record_operation("Execution lifecycle", stage, {"experiment_id": run_id, **details})


def _run_scenario_thread(run_id, scenario_key, n_events):
    spec = REGISTRY[scenario_key]

    def progress_cb(done, total, event_dict):
        with RUNS_LOCK:
            RUNS[run_id]["progress"] = {"done": done, "total": total}
            RUNS[run_id]["events"].append(event_dict)

    try:
        collector = LogCollector(run_id)
        _record_execution(run_id, "started")
        with RUNS_LOCK:
            RUNS[run_id]["status"] = "running"
        spec["module"].run(run_id, collector, n_events=n_events, progress_cb=progress_cb)
        with RUNS_LOCK:
            RUNS[run_id]["status"] = "analyzing"

        events = collector.all_events()
        fv = extract(events, run_id=run_id)

        collector.export_csv()
        collector.export_json()
        _record_execution(run_id, "complete", recorded_events=len(events))

        with RUNS_LOCK:
            RUNS[run_id]["status"] = "complete"
            RUNS[run_id]["feature_vector"] = fv.to_dict()
    except Exception as exc:  # keep the dashboard informative instead of hanging
        app.logger.exception("Experiment %s failed", run_id)
        try:
            _record_execution(run_id, "error", error_type=type(exc).__name__)
        except (OSError, sqlite3.Error):
            app.logger.exception("Could not persist failure status for experiment %s", run_id)
        with RUNS_LOCK:
            RUNS[run_id]["status"] = "error"
            RUNS[run_id]["error"] = str(exc)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/scenarios")
def api_scenarios():
    return jsonify({
        key: {
            "label": spec["label"],
            "description": spec["description"],
            "default_n_events": spec["default_n_events"],
            "target": LAB_TARGET,
        }
        for key, spec in REGISTRY.items()
    })


@app.route("/api/runs", methods=["GET"])
def api_runs_list():
    with RUNS_LOCK:
        live = {rid: _public_run_view(r) for rid, r in RUNS.items()}
    disk_only = [rid for rid in list_runs() if rid not in live]
    for rid in disk_only:
        view = {"run_id": rid, "status": "archived", "events": [],
                "progress": None, "feature_vector": None}
        try:
            events = load_run_events(rid)
            view.update(_event_summary(events))
            view["scenario"] = next((event["scenario"] for event in events
                                     if isinstance(event.get("scenario"), str)), None)
        except (OSError, ValueError, AttributeError, TypeError):
            app.logger.warning("Could not read archived run %r", rid)
            view["data_error"] = "The saved event log could not be read."
        live[rid] = view
    return jsonify(sorted(live.values(), key=lambda r: r["run_id"], reverse=True))


@app.route("/api/runs", methods=["POST"])
def api_runs_launch():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "The launch request must be a JSON object."}), 400
    scenario_key = body.get("scenario")
    if not isinstance(scenario_key, str) or scenario_key not in REGISTRY:
        return jsonify({"error": "Unknown scenario."}), 400
    if body.get("confirmed") is not True or body.get("target") != LAB_TARGET:
        return jsonify({"error": "Confirm the built-in loopback target before starting."}), 400
    n_events = body.get("n_events")
    if type(n_events) is not int or not 1 <= n_events <= 500:
        return jsonify({"error": "Event count must be an integer from 1 to 500."}), 400
    run_id = f"{scenario_key}_{int(time.time())}_{uuid.uuid4().hex[:6]}"

    with RUNS_LOCK:
        if any(run["status"] in ACTIVE_STATUSES for run in RUNS.values()):
            return jsonify({"error": "An experiment is already in progress."}), 409
        _record_execution(run_id, "approved", scenario_id=scenario_key, target=LAB_TARGET,
                          requested_events=n_events, collector="Python socket",
                          tool_version=platform.python_version())
        RUNS[run_id] = {
            "run_id": run_id, "scenario": scenario_key, "status": "queued",
            "progress": {"done": 0, "total": n_events}, "events": [],
            "feature_vector": None, "error": None,
        }

    t = threading.Thread(target=_run_scenario_thread, args=(run_id, scenario_key, n_events), daemon=True)
    try:
        t.start()
    except RuntimeError as error:
        with RUNS_LOCK:
            RUNS[run_id].update(status="error", error="Could not start the experiment worker.")
            _record_execution(run_id, "error", error_type=type(error).__name__)
        return jsonify({"error": "Could not start the experiment worker."}), 503

    return jsonify({"run_id": run_id, "status": "queued"}), 202


def _public_run_view(r):
    return {
        "run_id": r["run_id"], "scenario": r.get("scenario"), "status": r["status"],
        "progress": r.get("progress"), "feature_vector": r.get("feature_vector"),
        "error": r.get("error"), **_event_summary(r.get("events", [])),
    }


def _event_summary(events):
    if not isinstance(events, list):
        raise ValueError("Expected an event list")
    first = None
    last = None
    counts = Counter()
    for event in events:
        status = event.get("status")
        counts[status if status in ("success", "failed", "timeout") else "other"] += 1
        try:
            stamp = datetime.fromisoformat(event.get("timestamp", "").replace("Z", "+00:00"))
        except (ValueError, AttributeError):
            continue
        if stamp.tzinfo is not None:
            first = stamp if first is None else min(first, stamp)
            last = stamp if last is None else max(last, stamp)
    return {"n_events": len(events), "outcomes": dict(counts),
            "first_event_at": first.astimezone(timezone.utc).isoformat() if first else None,
            "last_event_at": last.astimezone(timezone.utc).isoformat() if last else None}


@app.route("/api/runs/<run_id>")
def api_run_detail(run_id):
    with RUNS_LOCK:
        if run_id in RUNS:
            r = dict(RUNS[run_id])
            r.update(_event_summary(r.get("events", [])))
            return jsonify(r)
    if run_id not in list_runs():
        return jsonify({"error": "run not found"}), 404
    try:
        events = load_run_events(run_id)
        summary = _event_summary(events)
    except (OSError, ValueError, AttributeError, TypeError):
        return jsonify({"error": "The saved event log could not be read."}), 500
    return jsonify({"run_id": run_id, "status": "archived", "events": events,
                    "feature_vector": None, **summary})


@app.route("/api/runs/<run_id>/events")
def api_run_events_stream(run_id):
    """Server-sent events stream so the dashboard updates live while a
    scenario is generating logs, instead of only showing a result at the end."""
    def gen():
        last_sent = 0
        idle_ticks = 0
        while True:
            with RUNS_LOCK:
                r = RUNS.get(run_id)
                if r is None:
                    yield "event: error\ndata: {}\n\n"
                    return
                new_events = r["events"][last_sent:]
                last_sent = len(r["events"])
                status = r["status"]
                feature_vector = r["feature_vector"]
                error = r.get("error")
            for ev in new_events:
                yield f"data: {json.dumps({'type': 'event', 'payload': ev})}\n\n"
            if status in ("complete", "error"):
                payload = {"type": "done", "status": status, "feature_vector": feature_vector, "error": error}
                yield f"data: {json.dumps(payload)}\n\n"
                return
            idle_ticks = 0 if new_events else idle_ticks + 1
            if idle_ticks > 1200:  # ~2 minutes of no progress, stop the stream
                return
            time.sleep(0.1)

    return Response(gen(), mimetype="text/event-stream")


@app.route("/api/runs/<run_id>/export/<fmt>")
def api_run_export(run_id, fmt):
    if fmt not in ("csv", "json"):
        return jsonify({"error": "fmt must be csv or json"}), 400
    if run_id not in list_runs():
        return jsonify({"error": "run not found"}), 404
    try:
        events = load_run_events(run_id)
        output = io.StringIO(newline="")
        if fmt == "csv":
            write_export_csv(output, events)
        else:
            write_export_json(output, run_id, events)
    except (OSError, ValueError, TypeError, AttributeError):
        return jsonify({"error": "The saved event log could not be exported."}), 500
    return send_file(io.BytesIO(output.getvalue().encode("utf-8")), as_attachment=True,
                     download_name=f"{run_id}_export.{fmt}")


@app.route("/api/dataset")
def api_dataset_status():
    return jsonify(dataset_builder.dataset_status())


@app.route("/api/dataset/rebuild", methods=["POST"])
def api_dataset_rebuild():
    snapshots, active, records = _report_snapshot()
    result = dataset_builder.build_and_write(snapshots=snapshots, executions=records)
    result["skipped"].extend({"run_id": run_id, "reason": "execution in progress"} for run_id in sorted(active))
    return jsonify(result), 201


@app.route("/api/dataset/export/<fmt>")
def api_dataset_export(fmt):
    if fmt not in ("csv", "json"):
        return jsonify({"error": "fmt must be csv or json"}), 400
    path = dataset_builder.DATASET_CSV if fmt == "csv" else dataset_builder.DATASET_JSON
    if not os.path.exists(path):
        return jsonify({"error": "no dataset has been built yet"}), 404
    return send_file(path, as_attachment=True)


def _report_snapshot():
    with RUNS_LOCK:
        active = {key for key, run in RUNS.items() if run["status"] in ACTIVE_STATUSES}
        snapshots = snapshot_logs(active)
        records = {key: value for key, value in handoff.execution_records().items() if key not in active}
    for run_id in records:
        snapshots.setdefault(run_id, ({}, []))
    return snapshots, active, records


@app.errorhandler(sqlite3.Error)
def audit_storage_error(error):
    app.logger.exception("Could not access local evidence audit storage")
    if request.accept_mimetypes.best == "application/json":
        return jsonify({"error": "The local evidence audit database is unavailable. Check the data directory and retry."}), 503
    return "The local evidence audit database is unavailable. Check the data directory and retry.", 503


@app.route("/evidence", methods=["GET", "POST"])
def evidence_workspace():
    snapshots, active, records = _report_snapshot()
    result = evidence.analyze(snapshots, active, records)
    quality = result["quality"]
    selection = request.values.get("experiment", "")
    if request.method == "POST":
        status = "empty" if quality["empty"] else "issues found" if quality["issues"] else "validated"
        validation_id = handoff.record_operation("Validate evidence", status, {
            "experiments": quality["experiments"], "valid_events": quality["valid_events"],
            "invalid_events": quality["invalid_events"], "analytical_records": quality["analytical_records"],
            "in_progress_excluded": quality["in_progress_excluded"], "findings": len(quality["issues"]),
        })
        return redirect(url_for("evidence_workspace", validation=validation_id,
                                experiment=selection or None), code=303)
    audit = handoff.history()
    validation_id = request.args.get("validation", type=int)
    validation = next((entry for entry in audit if entry["id"] == validation_id
                       and entry["operation"] == "Validate evidence"), None)
    return render_template("evidence.html", quality=quality, reports=result["reports"],
                           scenarios=handoff.CATALOG, audit=audit, schema=handoff.VERSION,
                           selection=selection, validation=validation)


def _export_problem(status, message):
    if request.accept_mimetypes.best == "application/json":
        return jsonify({"error": message}), status
    abort(status, message)


@app.post("/evidence/export")
def evidence_export():
    snapshots, active, records = _report_snapshot()
    selection = request.form.get("experiment_id", "")
    if selection:
        if selection in active:
            return _export_problem(409, "Wait for the selected run to finish before exporting its evidence.")
        if selection not in snapshots:
            return _export_problem(404, "The selected experiment is unavailable.")
    result = evidence.analyze(snapshots, active, records, selected=[selection] if selection else None)
    if not result["reports"]:
        handoff.record_operation("Export package", "blocked", {"reason": "No archived experiments"})
        return _export_problem(409, "No archived experiments are available to package.")
    try:
        package, manifest = handoff.build_package(result)
    except (OSError, ValueError):
        app.logger.exception("Evidence package generation failed")
        handoff.record_operation("Export package", "failed", {"experiment_id": selection or None})
        return _export_problem(500, "Could not generate and verify the evidence package.")
    checksum = sha256(package.getbuffer()).hexdigest()
    handoff.record_operation("Export package", "verified", {
        "export_id": manifest["export_id"], "experiment_id": selection or None,
        "sha256": checksum, **manifest["counts"],
    })
    return send_file(package, mimetype="application/zip", as_attachment=True,
                     download_name=f"cybersentinel-{manifest['export_id']}.zip")


@app.get("/evidence/reports/<run_id>")
def evidence_report(run_id):
    snapshots, active, records = _report_snapshot()
    result = evidence.analyze(snapshots, active, records)
    if run_id not in result["reports"]:
        abort(404, "The experiment report is unavailable.")
    report = handoff.report_document(result, run_id)
    return send_file(io.BytesIO(handoff.json_bytes(report)), mimetype="application/json",
                     as_attachment=True, download_name="experiment-report.json")


@app.get("/evidence/events/<run_id>")
def normalized_events(run_id):
    snapshots, active, records = _report_snapshot()
    if run_id not in snapshots:
        abort(404, "The archived experiment is unavailable.")
    result = evidence.analyze(snapshots, active, records, selected=[run_id])
    rows = result["events"]
    page_size = 25
    last = max(1, (len(rows) + page_size - 1) // page_size)
    page = max(1, min(last, request.args.get("page", default=1, type=int)))
    start = (page - 1) * page_size
    return render_template("normalized_events.html", run_id=run_id, rows=rows[start:start + page_size],
                           total=len(rows), page=page, last=last, fields=evidence.EVENT_FIELDS,
                           report=result["reports"][run_id])


@app.get("/evidence/source/<run_id>/<fmt>")
def evidence_source(run_id, fmt):
    if fmt not in ("json", "csv"):
        abort(404)
    with RUNS_LOCK:
        active = {key for key, run in RUNS.items() if run["status"] in ACTIVE_STATUSES}
        snapshots = snapshot_logs(active)
    if run_id not in snapshots or f".{fmt}" not in snapshots[run_id][0]:
        abort(404, "The original evidence file is unavailable.")
    return send_file(io.BytesIO(snapshots[run_id][0][f".{fmt}"]), mimetype="application/octet-stream",
                     as_attachment=True, download_name=f"collector.{fmt}")


def create_app():
    return app
