"""Read-only integration checks for the Member 1 local operator UI."""
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import operator_app
from lab.scripts.run_lab import build_plan


def test_overview_uses_available_project_artifacts():
    data = operator_app.overview()
    assert data["scenario_count"] == 3
    assert data["events"] > 0
    assert data["sessions"]
    assert data["recent"] == data["sessions"][0]["id"]
    assert any(item["id"] == "session_main" for item in data["sessions"])
    assert isinstance(data["exports"], list)
    main = next(item for item in data["sessions"] if item["id"] == "session_main")
    assert sum(main["time_distribution"].values()) == main["events"]


def test_scenario_catalogue_uses_repository_variants():
    catalogue = operator_app.scenario_catalogue()
    assert set(catalogue) == {"S0_BENIGN", "S1_RECON", "S2_FAILED_AUTH"}
    assert all(item["variants"] for item in catalogue.values())


def test_live_plan_filter_is_restricted_to_one_approved_scenario():
    plan = build_plan(seed=1337, reps=1, scenario="S2_FAILED_AUTH")
    assert len(plan) == len(operator_app.scenario_catalogue()["S2_FAILED_AUTH"]["variants"])
    assert {row["scenario_id"] for row in plan} == {"S2_FAILED_AUTH"}


def test_live_job_refuses_platform_without_linux_capture(monkeypatch):
    monkeypatch.setattr(operator_app.sys, "platform", "win32")
    task_id = "platform_guard_test"
    operator_app.TASKS[task_id] = {"status": "queued"}
    operator_app.run_live(task_id, "S0_BENIGN", "Test Operator")
    assert operator_app.TASKS[task_id]["status"] == "error"
    assert "requires Linux AF_PACKET" in operator_app.TASKS[task_id]["error"]
    assert not (operator_app.RAW / operator_app.TASKS[task_id]["experiment"]).exists()
    del operator_app.TASKS[task_id]


def test_event_explorer_joins_ground_truth_and_filters_scenario():
    data = operator_app.current_events("session_main", scenario="S1_RECON", page=1)
    assert data["total"] > 0
    assert len(data["items"]) <= 100
    assert all(row["scenario_id"] == "S1_RECON" for row in data["items"])
    assert all(row["label"] == "reconnaissance" for row in data["items"])
    assert all(row["ground_truth_source"] == "event_labels.csv joined by event_id" for row in data["items"])
    assert all("Execution manifest" in row["labeling_rationale"] for row in data["items"])
    assert {"timestamp_utc", "event_type", "collection_source"} <= data["items"][0].keys()


def test_event_explorer_search_and_pagination():
    first = operator_app.current_events("session_main", page=1, page_size=1)
    second = operator_app.current_events("session_main", page=2, page_size=1)
    assert first["total"] > 1
    assert first["items"][0]["event_id"] != second["items"][0]["event_id"]
    event_id = first["items"][0]["event_id"]
    found = operator_app.current_events("session_main", query=event_id)
    assert found["total"] == 1
    assert found["items"][0]["event_id"] == event_id


def test_event_detail_links_normalized_rows_to_raw_sources():
    app = operator_app.current_events("session_main", event_type="http_request", page=1, page_size=1)
    raw_app = operator_app.raw_event_detail("session_main", app["items"][0]["event_id"])
    assert raw_app["source_file"] == "target_app.log.jsonl"
    assert raw_app["raw_record_count"] >= 1
    assert raw_app["raw_records"][0]["event"] == "http_request"

    flows = operator_app.current_events("session_main", event_type="tcp_flow", page=1, page_size=1)
    raw_pcap = operator_app.raw_event_detail("session_main", flows["items"][0]["event_id"])
    assert raw_pcap["source_file"] == "capture.pcap"
    assert raw_pcap["raw_record_count"] >= 1
    assert {"flags", "sport", "dport"} <= raw_pcap["raw_records"][0].keys()


def test_lab_validation_reports_configured_loopback_scope():
    data = operator_app.lab_info()
    assert data["config"]["target_address"] == "127.0.0.1"
    assert data["checks"]
    assert any(c["check"] == "target_in_loopback_network" and c["passed"] for c in data["checks"])
    assert any(c["check"] == "raw_directory_read_write" for c in data["checks"])


def test_session_paths_and_exports_are_allowlisted():
    with pytest.raises(ValueError):
        operator_app.session_data("../session_main")
    with pytest.raises(ValueError):
        operator_app.export_session("session_main", "../../README.md")


def test_report_and_export_use_existing_session_artifacts(tmp_path, monkeypatch):
    monkeypatch.setattr(operator_app, "EXPORTS", tmp_path)
    report = operator_app.make_report("session_main")
    content = report.read_text(encoding="utf-8")
    assert "Controlled loopback collection" in content
    assert "12080" in content
    assert "Events: 4436" in content
    export = operator_app.export_session("session_main", "events.csv")
    assert export.read_bytes() == (operator_app.PROCESSED / "session_main" / "events.csv").read_bytes()


def test_ui_exposes_all_operator_modules_and_event_controls():
    ui = (ROOT / "operator_ui.html").read_text(encoding="utf-8")
    for page in ("overview", "lab", "scenarios", "monitor", "events", "pipeline", "labels", "datasets", "reports", "demo"):
        assert f'data-page="{page}"' in ui
    for control in ("timeFrom", "timeTo", "sourceFilter", "eventSort", "eventDetail"):
        assert f'id="{control}"' in ui
