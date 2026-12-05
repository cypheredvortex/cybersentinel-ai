import json, re
import pandas as pd
import pytest
from jsonschema import Draft202012Validator, FormatChecker
from conftest import ROOT, load
from collection.normalization.pipeline import FIELDS, model_feature_fields

TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")


def test_schema_is_valid_and_documents_every_field(schema):
    Draft202012Validator.check_schema(schema)
    assert set(schema["properties"]) == set(FIELDS)
    for k, v in schema["properties"].items():
        for meta in ("x-description", "x-unit", "x-mandatory", "x-missing_policy", "x-validation", "x-justification", "x-model_feature"):
            assert meta in v, (k, meta)
    assert "scenario_reference" not in schema["properties"], "ground truth must not be in the observation schema"


def test_exports_exist_and_are_valid_json_and_csv(ds, schema):
    events = json.loads((ds["proc"] / "events.json").read_text())
    df = load(ds)
    assert len(events) == len(df) > 0
    v = Draft202012Validator(schema, format_checker=FormatChecker())
    for e in events:
        assert not list(v.iter_errors(e)), e
    assert list(df.columns) == FIELDS
    assert [e["event_id"] for e in events] == df["event_id"].tolist()


def test_required_fields_have_no_nulls_and_types_are_correct(ds, schema):
    df = load(ds)
    for k in schema["required"]:
        assert df[k].notna().all(), k
    for c in ("source_port", "destination_port", "packet_count", "byte_count", "http_status"):
        nn = pd.to_numeric(df[c].dropna(), errors="raise")
        assert (nn == nn.round()).all(), c
    assert df["is_duplicate"].dtype == bool
    assert (df["duration"].dropna() >= 0).all()


def test_timestamps_are_normalized_utc_and_sorted(ds):
    df = load(ds)
    assert df["timestamp_utc"].map(lambda s: bool(TS.match(s))).all()
    assert df["timestamp_utc"].is_monotonic_increasing
    pd.to_datetime(df["timestamp_utc"], utc=True)  # parseable


def test_missing_value_policy(ds):
    df = load(ds)
    flows, au, http = (df[df.event_type == t] for t in ("tcp_flow", "auth_attempt", "http_request"))
    for c in ("connection_state", "duration", "packet_count", "byte_count"):
        assert flows[c].notna().all() and df[df.event_type != "tcp_flow"][c].isna().all(), c
    assert au["auth_result"].notna().all()
    assert df[df.event_type != "auth_attempt"]["auth_result"].isna().all()
    assert http["http_status"].notna().all()
    assert df[df.collection_source == "pcap_lo"]["http_status"].isna().all()
    assert df["duplicate_of"].notna().sum() == df["is_duplicate"].sum()


def test_event_ids_unique_and_stable(ds):
    df = load(ds)
    assert df["event_id"].is_unique
    assert df["event_id"].str.match(r"^evt_[0-9a-f]{16}$").all()


def test_dataset_card_statistics_consistent(ds):
    card = json.loads((ds["proc"] / "dataset_card.json").read_text())
    df = load(ds)
    assert card["events_total"] == len(df)
    assert sum(card["class_distribution_events"].values()) == len(df) - card["unlabeled_events"]
    assert card["capture_completeness"]["complete"], card["capture_completeness"]
    assert card["feature_list"] == model_feature_fields()


def test_automated_quality_report(ds):
    card = json.loads((ds["proc"] / "dataset_card.json").read_text())
    report = json.loads((ds["proc"] / "quality_report.json").read_text())
    if ds["name"] == "session_main":
        assert card["quality_gate_passed"] is True
        assert report["passed"] is True
        assert report["issues"] == []
    else:
        assert card["quality_gate_passed"] is False
        assert "fewer than 60 independent executions" in report["issues"]
    assert report["independent_runs"] == len(pd.read_csv(ds["truth"] / "run_labels.csv"))
    assert report["ground_truth_coverage"]["unlabeled_events"] == 0
    assert report["leakage_findings"] == []
    assert report["split_specification"]["group_column"] == "run_id"
