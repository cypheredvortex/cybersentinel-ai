"""
Automated tests covering: scenario -> log collector -> feature extractor
-> dataset builder (the Member 1 -> Member 2 handoff), plus schema/export
sanity checks.
Run with: python -m pytest tests/ -v
"""

import os
import sys
import uuid

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.log_collector import LogCollector
from core.feature_extractor import extract
from core.schema import LogEvent
from core import dataset_builder
from core import log_collector
from scenarios import REGISTRY


@pytest.fixture(autouse=True)
def isolate_run_files(tmp_path, monkeypatch):
    monkeypatch.setattr(log_collector, "LOGS_DIR", str(tmp_path / "logs"))
    monkeypatch.setattr(log_collector, "EXPORTS_DIR", str(tmp_path / "exports"))


def _run(scenario_key, n_events=6):
    run_id = f"test_{scenario_key}_{uuid.uuid4().hex[:6]}"
    collector = LogCollector(run_id)
    REGISTRY[scenario_key]["module"].run(run_id, collector, n_events=n_events)
    return run_id, collector


def test_schema_roundtrip():
    ev = LogEvent.new(
        run_id="r1", scenario="baseline", source_ip="127.0.0.1", dest_ip="127.0.0.1",
        dest_port=9999, protocol="tcp", event_type="connection", status="success",
        payload_size=10, duration_ms=1.2, label="benign",
    )
    d = ev.to_dict()
    assert d["scenario"] == "baseline"
    assert d["event_id"]


def test_baseline_scenario_generates_events():
    run_id, collector = _run("baseline", n_events=5)
    events = collector.all_events()
    assert len(events) == 5
    assert all(e["scenario"] == "baseline" for e in events)


def test_recon_scenario_generates_events():
    run_id, collector = _run("recon", n_events=8)
    events = collector.all_events()
    assert len(events) == 8
    assert all(e["event_type"] == "port_probe" for e in events)
    assert len({e["dest_port"] for e in events}) > 1  # recon spreads across ports


def test_auth_failure_scenario_has_failures_then_success():
    run_id, collector = _run("auth_failure", n_events=6)
    events = collector.all_events()
    assert len(events) == 6
    assert events[-1]["status"] == "success"  # last attempt uses the real secret
    assert sum(1 for e in events if e["status"] == "failed") >= 1


def test_feature_extraction_shapes():
    run_id, collector = _run("recon", n_events=10)
    fv = extract(collector.all_events(), run_id=run_id)
    assert fv.n_events == 10
    assert len(fv.to_vector()) == len(fv.FEATURE_ORDER)


def test_export_csv_and_json(tmp_path=None):
    run_id, collector = _run("baseline", n_events=4)
    csv_path = collector.export_csv()
    json_path = collector.export_json()
    assert os.path.exists(csv_path)
    assert os.path.exists(json_path)


def test_dataset_builder_produces_one_row_per_readable_run():
    run_id_a, _ = _run("baseline", n_events=4)
    run_id_b, _ = _run("auth_failure", n_events=5)
    rows, skipped = dataset_builder.build_rows(run_ids=[run_id_a, run_id_b, "no-such-run"])
    by_id = {row["run_id"]: row for row in rows}
    assert by_id[run_id_a]["scenario"] == "baseline"
    assert by_id[run_id_b]["scenario"] == "auth_failure"
    assert by_id[run_id_a]["n_events"] == 4
    assert any(s["run_id"] == "no-such-run" for s in skipped)
    # never fabricates a label for an unreadable/missing run
    assert all(row["scenario"] in ("baseline", "auth_failure") for row in rows)


def test_dataset_builder_writes_consistent_csv_and_json(tmp_path, monkeypatch):
    run_id, _ = _run("recon", n_events=6)
    monkeypatch.setattr(dataset_builder, "DATASET_DIR", str(tmp_path))
    monkeypatch.setattr(dataset_builder, "DATASET_CSV", str(tmp_path / "handoff_dataset.csv"))
    monkeypatch.setattr(dataset_builder, "DATASET_JSON", str(tmp_path / "handoff_dataset.json"))
    result = dataset_builder.build_and_write(run_ids=[run_id])
    assert result["n_rows"] == 1
    assert os.path.exists(result["csv_path"])
    assert os.path.exists(result["json_path"])
    assert result["by_scenario"] == {"recon": 1}
