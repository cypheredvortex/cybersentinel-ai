import csv
import io
import json
import time

import pytest

from core import dataset_builder, log_collector
from dashboard import app as dashboard_app
from dashboard.app import RUNS, RUNS_LOCK, app
from scenarios import REGISTRY


@pytest.fixture
def client(tmp_path, monkeypatch):
    logs = tmp_path / "logs"
    logs.mkdir()
    monkeypatch.setattr(log_collector, "LOGS_DIR", str(logs))
    monkeypatch.setattr(log_collector, "EXPORTS_DIR", str(tmp_path / "exports"))
    monkeypatch.setattr(dataset_builder, "DATASET_DIR", str(tmp_path / "dataset"))
    monkeypatch.setattr(dataset_builder, "DATASET_CSV", str(tmp_path / "dataset" / "handoff_dataset.csv"))
    monkeypatch.setattr(dataset_builder, "DATASET_JSON", str(tmp_path / "dataset" / "handoff_dataset.json"))
    return app.test_client(), logs


def save(logs, run_id, events):
    (logs / f"{run_id}.json").write_text(json.dumps({"events": events}), encoding="utf-8")


def test_dashboard_summarizes_and_exports_saved_events(client):
    http, logs = client
    events = [
        {"scenario": "baseline", "status": "failed", "timestamp": "2026-01-02T10:00:00+01:00"},
        {"scenario": "baseline", "status": "success", "timestamp": "2026-01-02T08:30:00Z"},
        {"scenario": "baseline", "status": None, "timestamp": None},
    ]
    save(logs, "saved", events)

    assert http.get("/").status_code == 200
    run, = http.get("/api/runs").json
    assert run["status"] == "archived"
    assert run["scenario"] == "baseline"
    assert run["outcomes"] == {"success": 1, "failed": 1, "other": 1}
    assert run["n_events"] == 3
    assert run["first_event_at"] == "2026-01-02T08:30:00+00:00"
    assert run["last_event_at"] == "2026-01-02T09:00:00+00:00"
    assert http.get("/api/runs/saved").json["events"] == events
    exported_json = http.get("/api/runs/saved/export/json")
    assert exported_json.status_code == 200
    assert exported_json.json["events"] == events
    exported_csv = http.get("/api/runs/saved/export/csv")
    assert exported_csv.status_code == 200
    assert [row["status"] for row in csv.DictReader(io.StringIO(exported_csv.text))] == ["failed", "success", ""]
    assert not (logs / "saved.csv").exists()


def test_dashboard_distinguishes_missing_empty_and_unreadable_logs(client):
    http, logs = client
    assert http.get("/api/runs").json == []
    save(logs, "empty", [])
    (logs / "broken.json").write_text('{"events":', encoding="utf-8")

    runs = {run["run_id"]: run for run in http.get("/api/runs").json}
    assert runs["empty"]["n_events"] == 0
    assert runs["empty"]["first_event_at"] is None
    assert "n_events" not in runs["broken"]
    assert runs["broken"]["data_error"]
    assert http.get("/api/runs/empty").json["events"] == []
    assert http.get("/api/runs/broken").status_code == 500
    assert http.get("/api/runs/broken/export/csv").status_code == 500
    assert http.get("/api/runs/missing").status_code == 404
    assert http.get("/api/runs/missing/export/csv").status_code == 404
    assert http.get("/api/runs/empty/export/txt").status_code == 400
    assert not (logs / "missing.csv").exists()


def test_scenarios_endpoint_lists_authorized_scenarios(client):
    http, _ = client
    body = http.get("/api/scenarios").json
    assert set(body) == set(REGISTRY)
    for key, spec in REGISTRY.items():
        assert body[key]["label"] == spec["label"]
        assert body[key]["default_n_events"] == spec["default_n_events"]


def test_launching_a_run_generates_logs_reachable_from_the_api(client):
    http, _ = client
    launch = http.post("/api/runs", json={"scenario": "baseline", "n_events": 3,
                                         "target": "127.0.0.1", "confirmed": True})
    assert launch.status_code == 202
    run_id = launch.json["run_id"]

    for _ in range(100):
        detail = http.get(f"/api/runs/{run_id}").json
        if detail["status"] in ("complete", "error"):
            break
        time.sleep(0.05)
    assert detail["status"] == "complete"
    assert detail["n_events"] == 3
    assert detail["feature_vector"]["n_events"] == 3
    with RUNS_LOCK:
        RUNS.pop(run_id)
    report = http.get(f"/evidence/reports/{run_id}").json
    assert report["execution_outcome"] == "complete"
    assert report["requested_events"] == 3
    assert report["started_at"] < report["ended_at"]
    assert report["approved_configuration"]["target"] == "127.0.0.1"


def test_launching_an_unknown_scenario_is_rejected(client):
    http, _ = client
    response = http.post("/api/runs", json={"scenario": "not-a-real-scenario"})
    assert response.status_code == 400


@pytest.mark.parametrize("override", [{"confirmed": False}, {"target": "192.0.2.10"},
                                     {"target": "127.0.0.2"}, {"target": "localhost"},
                                     {"n_events": "3"}, {"n_events": 501}, {"n_events": True}])
def test_launch_requires_validated_explicit_configuration(client, override):
    http, logs = client
    approved = {"scenario": "baseline", "target": "127.0.0.1", "n_events": 3, "confirmed": True}
    assert http.post("/api/runs", json=approved | override).status_code == 400
    assert not list(logs.iterdir())


def test_existing_active_run_blocks_second_admission(client, monkeypatch):
    http, _ = client
    with RUNS_LOCK:
        monkeypatch.setitem(RUNS, "busy", {"status": "running"})
    approved = {"scenario": "baseline", "target": "127.0.0.1", "n_events": 3, "confirmed": True}
    assert http.post("/api/runs", json=approved).status_code == 409


def test_failed_collector_initialization_has_a_durable_report(client, monkeypatch):
    http, _ = client

    def fail_collector(run_id):
        raise OSError("test collector unavailable")

    monkeypatch.setattr(dashboard_app, "LogCollector", fail_collector)
    approved = {"scenario": "baseline", "target": "127.0.0.1", "n_events": 3, "confirmed": True}
    launch = http.post("/api/runs", json=approved)
    assert launch.status_code == 202
    run_id = launch.json["run_id"]
    for _ in range(100):
        if http.get(f"/api/runs/{run_id}").json["status"] == "error":
            break
        time.sleep(0.02)
    with RUNS_LOCK:
        assert RUNS.pop(run_id)["status"] == "error"
    report = http.get(f"/evidence/reports/{run_id}").json
    assert report["execution_outcome"] == "error"
    assert report["started_at"] is None
    assert report["evidence"] == []
    assert http.post("/evidence/export", data={"experiment_id": run_id}).status_code == 200


def test_dataset_rebuild_and_export_reflect_real_runs(client):
    http, _ = client
    launch = http.post("/api/runs", json={"scenario": "baseline", "n_events": 3,
                                         "target": "127.0.0.1", "confirmed": True})
    run_id = launch.json["run_id"]
    for _ in range(100):
        if http.get(f"/api/runs/{run_id}").json["status"] in ("complete", "error"):
            break
        time.sleep(0.05)

    assert http.get("/api/dataset").json["exists"] is False
    rebuild = http.post("/api/dataset/rebuild")
    assert rebuild.status_code == 201
    assert rebuild.json["n_rows"] == 1
    assert rebuild.json["by_scenario"] == {"baseline": 1}

    status = http.get("/api/dataset").json
    assert status["exists"] is True
    assert status["n_rows"] == 1

    csv_export = http.get("/api/dataset/export/csv")
    assert csv_export.status_code == 200
    rows = list(csv.DictReader(io.StringIO(csv_export.text)))
    assert rows[0]["scenario"] == "baseline"

    assert http.get("/api/dataset/export/txt").status_code == 400
