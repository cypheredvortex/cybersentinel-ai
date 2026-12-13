"""
CyberSentinel AI - Dataset builder (Red Team Member 1 -> Member 2 handoff)
============================================================================
This is Member 1's half of the handoff contract: turn the raw, per-run
event logs this lab has actually recorded (data/logs/*.json) into one
consolidated, versioned dataset of run-level feature vectors, each
tagged with its ground-truth scenario label.

Member 2 reads this file to train their recommender. This module does
NOT choose a recommendation-class vocabulary, train a model, or predict
anything - that modeling work belongs to Member 2. It only aggregates
real, already-collected lab telemetry into a tidy, reproducible export.

Row shape: <FeatureVector.FEATURE_ORDER columns>, run_id, scenario, n_events

`scenario` is the ground-truth label (which authorized scenario produced
the run) - Member 2 is free to map these three labels onto whatever
recommendation-class scheme they design.
"""

import csv
import json
import os
from datetime import datetime, timezone

from core.evidence import analyze
from core.log_collector import snapshot_logs
from core.schema import FeatureVector, SCHEMA_VERSION

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATASET_DIR = os.path.join(BASE_DIR, "dataset")
DATASET_CSV = os.path.join(DATASET_DIR, "handoff_dataset.csv")
DATASET_JSON = os.path.join(DATASET_DIR, "handoff_dataset.json")

COLUMNS = list(FeatureVector.FEATURE_ORDER) + ["run_id", "scenario", "n_events"]


def build_rows(run_ids=None, snapshots=None, executions=None):
    """Format validated analytical records using the original handoff columns."""
    snapshots = snapshot_logs(set()) if snapshots is None else snapshots
    skipped = []
    if run_ids is not None:
        run_ids = tuple(run_ids)
        skipped.extend({"run_id": run_id, "reason": "no recorded evidence"}
                       for run_id in run_ids if run_id not in snapshots)
    result = analyze(snapshots, executions=executions, selected=run_ids)
    rows = [{key: row[key] for key in FeatureVector.FEATURE_ORDER} |
            {"run_id": row["experiment_id"], "scenario": row["scenario_id"], "n_events": row["n_events"]}
            for row in result["analytics"]]
    skipped.extend({"run_id": item["experiment_id"], "reason": item["reason"]}
                   for item in result["quality"]["excluded_experiments"])
    return rows, skipped


def write_dataset(rows, generated_at=None):
    os.makedirs(DATASET_DIR, exist_ok=True)
    generated_at = generated_at or datetime.now(timezone.utc).isoformat()

    with open(DATASET_CSV, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)

    with open(DATASET_JSON, "w") as f:
        json.dump(
            {
                "schema_version": SCHEMA_VERSION,
                "generated_at": generated_at,
                "feature_order": list(FeatureVector.FEATURE_ORDER),
                "n_rows": len(rows),
                "rows": rows,
            },
            f,
            indent=2,
        )

    return DATASET_CSV, DATASET_JSON


def build_and_write(run_ids=None, snapshots=None, executions=None):
    rows, skipped = build_rows(run_ids, snapshots=snapshots, executions=executions)
    csv_path, json_path = write_dataset(rows)
    return {
        "csv_path": csv_path,
        "json_path": json_path,
        "n_rows": len(rows),
        "skipped": skipped,
        "by_scenario": _counts_by_scenario(rows),
    }


def _counts_by_scenario(rows):
    counts = {}
    for row in rows:
        counts[row["scenario"]] = counts.get(row["scenario"], 0) + 1
    return counts


def dataset_status():
    """Current on-disk dataset status, without rebuilding it - used by the
    dashboard to show whether a handoff export exists and how fresh it is."""
    if not os.path.exists(DATASET_JSON):
        return {"exists": False}
    try:
        with open(DATASET_JSON) as f:
            envelope = json.load(f)
        rows = envelope["rows"]
        if not isinstance(rows, list) or any(
            not isinstance(row, dict) or not isinstance(row.get("scenario"), str) for row in rows
        ):
            raise ValueError("Invalid feature dataset rows")
        if envelope.get("n_rows", len(rows)) != len(rows):
            raise ValueError("Invalid feature dataset row count")
    except (OSError, ValueError, TypeError, KeyError):
        return {"exists": True, "readable": False}
    return {
        "exists": True,
        "readable": True,
        "generated_at": envelope.get("generated_at"),
        "n_rows": len(rows),
        "by_scenario": _counts_by_scenario(rows),
        "formats": {"csv": os.path.isfile(DATASET_CSV), "json": True},
    }
