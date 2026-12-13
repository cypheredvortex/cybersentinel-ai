import io
import json
from hashlib import sha256
from zipfile import ZipFile

import pytest

from core import dataset_builder, evidence, handoff, log_collector
from core.schema import LogEvent, SCHEMA_VERSION
from dashboard.app import RUNS, RUNS_LOCK, app


def event(run_id, **overrides):
    row = LogEvent.new(run_id, "baseline", source_ip="127.0.0.1", dest_ip="127.0.0.1",
                       dest_port=9100, protocol="tcp", event_type="connection", status="success",
                       payload_size=5, duration_ms=1.5).to_dict()
    return row | overrides


def envelope(run_id, *events):
    return json.dumps({"run_id": run_id, "schema_version": SCHEMA_VERSION, "events": events}).encode()


def test_validation_preserves_raw_and_tracks_exclusions():
    duplicate = event("beta")
    alpha = event("alpha", timestamp="2026-12-12T10:00:00+01:00", duration_ms=None)
    beta = envelope("beta", duplicate, event("beta", status=["failed"]), event("wrong"),
                    event("beta", timestamp="2026-12-12T10:00:00"), 42)
    result = evidence.analyze({
        "alpha": ({".json": envelope("alpha", alpha)}, []),
        "beta": ({".json": beta}, []),
        "gamma": ({".json": envelope("gamma", event("gamma", event_id=duplicate["event_id"]))}, []),
        "corrupt": ({".json": b"{"}, []),
        "empty": ({".json": envelope("empty")}, []),
        "mixed": ({".json": envelope("mixed", event("mixed"), event("mixed", scenario="recon"))}, []),
    }, excluded={"running"})
    quality = result["quality"]
    assert (quality["valid_events"], quality["invalid_events"], quality["duplicate_events"]) == (1, 8, 2)
    assert quality["in_progress_excluded"] == ["running"]
    assert quality["missing_values"]["duration_ms"] == 1
    assert not result["analytics"]
    normalized, = result["events"]
    assert normalized["timestamp"] == "2026-12-12T09:00:00.000000+00:00"
    assert normalized["duration_ms"] is None
    assert result["raw"]["raw_logs/0002/collector.json"] == beta
    assert result["reports"]["corrupt"]["state"] == "unreadable"
    assert result["reports"]["empty"]["state"] == "empty"


def test_verified_package_resolves_every_event_and_detects_tampering():
    raw = envelope("alpha", event("alpha"), event("alpha", status="failed"))
    result = evidence.analyze({"alpha": ({".json": raw, ".csv": b"original collector csv\r\n"}, [])})
    package, manifest = handoff.build_package(result)
    assert handoff.verify_package(package) == manifest
    assert manifest["counts"]["analytical_records"] == 1
    damaged = io.BytesIO()
    with ZipFile(package) as archive, ZipFile(damaged, "w") as modified:
        for line in archive.read("events.jsonl").splitlines():
            record = json.loads(line)
            name, pointer = record["raw_evidence_ref"].split("#")
            index = int(pointer.rsplit("/", 1)[1])
            assert archive.read(name) == raw
            assert json.loads(archive.read(name))["events"][index]["event_id"] == record["event_id"]
        for name in archive.namelist():
            modified.writestr(name, b"changed" if name == "events.csv" else archive.read(name))
    with pytest.raises(ValueError, match="SHA-256 mismatch for events.csv"):
        handoff.verify_package(damaged)


def test_legacy_rebuild_uses_validated_records():
    snapshots = {"good": ({".json": envelope("good", event("good"))}, []),
                 "bad": ({".json": envelope("bad", event("bad", dest_port="9100"))}, [])}
    rows, skipped = dataset_builder.build_rows(iter(("good", "bad", "missing")), snapshots=snapshots)
    assert [row["run_id"] for row in rows] == ["good"]
    assert {item["run_id"] for item in skipped} == {"bad", "missing"}


def test_selected_export_preserves_archive_wide_duplicate_findings(tmp_path, monkeypatch):
    logs = tmp_path / "logs"
    logs.mkdir()
    monkeypatch.setattr(log_collector, "LOGS_DIR", str(logs))
    (logs / "alpha.json").write_bytes(envelope("alpha", event("alpha", event_id="duplicate")))
    (logs / "beta.json").write_bytes(envelope("beta", event("beta", event_id="duplicate")))
    client = app.test_client()

    response = client.post("/evidence/export", data={"experiment_id": "alpha"})
    assert response.status_code == 200
    with ZipFile(io.BytesIO(response.data)) as archive:
        assert json.loads(archive.read("manifest.json"))["experiment_ids"] == ["alpha"]
        assert archive.read("events.jsonl") == b""
        quality = json.loads(archive.read("quality.json"))
        assert quality["invalid_events"] == quality["duplicate_events"] == 1
        assert quality["source_files"] == 1
        assert quality["issues"][0]["reason"] == "duplicate event_id"

    rows, skipped = dataset_builder.build_rows(["alpha"])
    assert not rows
    assert [item["run_id"] for item in skipped] == ["alpha"]
    assert "No events passed validation" in client.get("/evidence/events/alpha").text


def test_event_count_mismatch_keeps_events_but_excludes_aggregate():
    result = evidence.analyze(
        {"short": ({".json": envelope("short", event("short"))}, [])},
        executions={"short": {"scenario_id": "baseline", "execution_outcome": "complete", "requested_events": 2}},
    )
    assert result["quality"]["valid_events"] == 1
    assert not result["analytics"]
    assert result["quality"]["excluded_experiments"] == [
        {"experiment_id": "short", "reason": "recorded event count does not match the approved request"}
    ]


def test_normalized_event_browser_paginates_and_links_to_evidence(tmp_path, monkeypatch):
    logs = tmp_path / "logs"
    logs.mkdir()
    monkeypatch.setattr(log_collector, "LOGS_DIR", str(logs))
    events = [event("alpha") for _ in range(26)]
    (logs / "alpha.json").write_bytes(envelope("alpha", *events))
    client = app.test_client()
    first = client.get("/evidence/events/alpha")
    assert first.status_code == 200
    assert "Page 1 of 2" in first.text
    assert events[-1]["event_id"] not in first.text
    second = client.get("/evidence/events/alpha?page=2")
    assert "Page 2 of 2" in second.text
    assert events[-1]["event_id"] in second.text
    assert "collector.json#/events/25" in second.text
    assert "/evidence?experiment=alpha#evidence-title" in second.text
    assert client.get("/evidence/events/missing").status_code == 404


def test_interrupted_collector_write_keeps_previous_evidence(tmp_path, monkeypatch):
    monkeypatch.setattr(log_collector, "LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setattr(log_collector, "EXPORTS_DIR", str(tmp_path / "exports"))
    collector = log_collector.LogCollector("archive")
    first = LogEvent(**event("archive"))
    collector.write(first)

    def fail_replace(*args):
        raise OSError("replacement blocked")

    monkeypatch.setattr(log_collector.os, "replace", fail_replace)
    with pytest.raises(OSError, match="replacement blocked"):
        collector.write(LogEvent(**event("archive")))
    assert collector.all_events() == log_collector.load_run_events("archive") == [first.to_dict()]
    assert not list((tmp_path / "logs").glob("*.tmp"))


@pytest.mark.parametrize("failures", [1, 4])
def test_collector_retries_windows_replace_errors(tmp_path, monkeypatch, failures):
    monkeypatch.setattr(log_collector, "LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setattr(log_collector, "EXPORTS_DIR", str(tmp_path / "exports"))
    collector = log_collector.LogCollector("archive")
    initial = collector.write(LogEvent(**event("archive")))
    subsequent = LogEvent(**event("archive"))
    original_replace = log_collector.os.replace
    attempts = 0

    def transient_replace(source, destination):
        nonlocal attempts
        attempts += 1
        assert json.loads((tmp_path / "logs" / "archive.json").read_bytes())["events"] == [initial]
        if attempts <= failures:
            error = PermissionError("replacement blocked")
            error.winerror = 32
            raise error
        original_replace(source, destination)

    monkeypatch.setattr(log_collector.os, "replace", transient_replace)
    if failures == 1:
        collector.write(subsequent)
        assert log_collector.load_run_events("archive") == [initial, subsequent.to_dict()]
        assert attempts == 2
    else:
        with pytest.raises(PermissionError, match="replacement blocked"):
            collector.write(subsequent)
        assert log_collector.load_run_events("archive") == [initial]
        assert attempts == 4
    assert not list((tmp_path / "logs").glob("*.tmp"))


def test_workspace_validation_export_and_durable_audit(tmp_path, monkeypatch):
    logs = tmp_path / "logs"
    logs.mkdir()
    monkeypatch.setattr(log_collector, "LOGS_DIR", str(logs))
    client = app.test_client()
    assert "Evidence &amp; export" in client.get("/").text
    assert client.post("/evidence/export").status_code == 409
    raw = envelope("archive", event("archive"))
    (logs / "archive.json").write_bytes(raw)
    (logs / "active.json").write_bytes(envelope("active", event("active")))
    with RUNS_LOCK:
        monkeypatch.setitem(RUNS, "active", {"status": "running"})
    validation = client.post("/evidence")
    assert validation.status_code == 303
    page = client.get(validation.location)
    assert page.status_code == 200
    assert "Validation recorded." in page.text
    assert client.get(validation.location).status_code == 200
    assert "1 in-progress run excluded" in page.text
    assert sha256(raw).hexdigest() in page.text
    assert client.get("/evidence/source/archive/json").data == raw
    assert client.get("/evidence/source/archive/csv").status_code == 404
    assert client.get("/evidence/reports/archive").json["execution_outcome"] is None
    assert client.post("/evidence/export", data={"experiment_id": "active"}).status_code == 409
    response = client.post("/evidence/export", data={"experiment_id": "archive"})
    assert response.status_code == 200
    manifest = handoff.verify_package(io.BytesIO(response.data))
    assert manifest["experiment_ids"] == ["archive"]
    audit = handoff.history()
    assert [entry["result"] for entry in audit] == ["verified", "validated", "blocked"]
    assert audit[0]["details"]["sha256"] == sha256(response.data).hexdigest()
    assert (logs / "archive.json").read_bytes() == raw
