"""Validate and summarize archived collector evidence without running scenarios."""

import ipaddress
import json
import math
import re
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256

from core.feature_extractor import extract
from core.schema import FeatureVector, SCENARIOS, SCHEMA_VERSION

VERSION = "1.0.0"
OUTCOMES = {"success", "failed", "timeout"}
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")
EVENT_FIELDS = {
    "event_id": "identifier", "experiment_id": "identifier", "scenario_id": "scenario",
    "timestamp": "UTC datetime", "event_type": "identifier", "source_ip": "IP address or null",
    "dest_ip": "IP address or null", "source_port": "port or null", "dest_port": "port or null",
    "protocol": "tcp, udp or null", "service": "string or null", "status": "event outcome",
    "payload_size": "nonnegative integer or null", "duration_ms": "nonnegative number or null",
    "tool": "string or null", "raw_evidence_ref": "archive path and JSON pointer",
}
EXPERIMENT_FIELDS = {
    "experiment_id": "source filename stem", "scenario_id": "scenario or null",
    "provenance": "archived collector log", "state": "unreadable, empty, partial or observed",
    "first_event_at": "UTC datetime or null", "last_event_at": "UTC datetime or null",
    "started_at": "UTC datetime or null", "ended_at": "UTC datetime or null",
    "execution_outcome": "string or null", "requested_events": "integer or null",
    "source_schema_version": "string or null", "observed_destinations": "JSON array of addresses",
    "observed_events": "nonnegative integer",
    "valid_events": "nonnegative integer", "success": "nonnegative integer",
    "failed": "nonnegative integer", "timeout": "nonnegative integer",
    "report_path": "archive path",
}


def _timestamp(value):
    try:
        stamp = datetime.fromisoformat(value)
        if stamp.utcoffset() is not None:
            return stamp.astimezone(timezone.utc).isoformat(timespec="microseconds")
    except (ValueError, TypeError, OverflowError):
        pass
    return None


def _ip(value):
    if isinstance(value, str):
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            pass
    return None


def _integer(value, maximum=None):
    return type(value) is int and 0 <= value and (maximum is None or value <= maximum)


def _token(value):
    return isinstance(value, str) and TOKEN.fullmatch(value) is not None


def _scenario(value):
    return isinstance(value, str) and value in SCENARIOS


def _normalize(record, experiment_id, scenario_id, reference, missing):
    if not isinstance(record, dict):
        return None, ["expected an event object"]
    row = {key: record.get(key) for key in EVENT_FIELDS}
    row.update(experiment_id=experiment_id, scenario_id=scenario_id, raw_evidence_ref=reference)
    row["timestamp"] = _timestamp(record.get("timestamp"))
    row["source_ip"] = _ip(record.get("source_ip"))
    row["dest_ip"] = _ip(record.get("dest_ip"))
    number = record.get("duration_ms")
    required = {
        "event_id": _token(record.get("event_id")),
        "timestamp": row["timestamp"] is not None,
        "event_type": _token(record.get("event_type")),
        "run_id": record.get("run_id") == experiment_id,
        "scenario": scenario_id is not None and record.get("scenario") == scenario_id,
        "status": isinstance(record.get("status"), str) and record["status"] in OUTCOMES,
        "schema_version": record.get("schema_version") == SCHEMA_VERSION,
    }
    optional = {
        "source_ip": row["source_ip"] is not None,
        "dest_ip": row["dest_ip"] is not None,
        "source_port": _integer(record.get("source_port"), 65535),
        "dest_port": _integer(record.get("dest_port"), 65535),
        "protocol": record.get("protocol") in ("tcp", "udp"),
        "service": _token(record.get("service")),
        "payload_size": _integer(record.get("payload_size"), 2**53 - 1),
        "duration_ms": type(number) in (int, float) and 0 <= number <= 2**53 - 1 and math.isfinite(number),
        "tool": _token(record.get("tool")),
    }
    errors = []
    for field, valid in (required | optional).items():
        if record.get(field) is None:
            missing[field] += 1
            if field in required:
                errors.append(f"missing {field}")
        elif not valid:
            errors.append(f"invalid or inconsistent {field}")
    return row, errors


def _read_events(payload, run_id):
    if payload is None:
        return [], None, "No JSON event envelope"
    try:
        envelope = json.loads(payload)
    except (ValueError, UnicodeError, RecursionError):
        return [], None, "Malformed JSON event envelope"
    if not isinstance(envelope, dict) or not isinstance(envelope.get("events"), list):
        return [], None, "Expected a JSON object with an events array"
    version = envelope.get("schema_version")
    version = version if _token(version) or version == SCHEMA_VERSION else None
    if not _token(run_id) or envelope.get("run_id") != run_id or version != SCHEMA_VERSION:
        return envelope["events"], version, "Inconsistent experiment ID or unsupported envelope schema"
    return envelope["events"], version, None


def analyze(snapshots, excluded=(), executions=None, *, selected=None):
    executions = executions or {}
    scope = set(snapshots) if selected is None else set(selected)
    raw, reports, normalized, analytical = {}, {}, [], []
    issues, missing, candidates = [], Counter(), []
    id_counts = Counter()
    for ordinal, (run_id, (files, read_errors)) in enumerate(snapshots.items(), 1):
        events, version, envelope_error = _read_events(files.get(".json"), run_id)
        # Duplicate detection covers the archive even when the output selects one run.
        id_counts.update(event["event_id"] for event in events
                         if isinstance(event, dict) and _token(event.get("event_id")))
        if run_id not in scope:
            continue
        execution = executions.get(run_id)
        prefix = f"raw_logs/{ordinal:04d}"
        for suffix, contents in files.items():
            raw[f"{prefix}/collector{suffix}"] = contents
        source = f"{prefix}/collector.json"
        scenarios = {event["scenario"] for event in events if isinstance(event, dict)
                     and _scenario(event.get("scenario"))}
        scenario = execution.get("scenario_id") if execution else (
            next(iter(scenarios)) if len(scenarios) == 1 else None)
        problems = list(read_errors)
        if envelope_error:
            problems.append(envelope_error)
        if len(scenarios) > 1:
            problems.append("Multiple scenario IDs in one experiment")
        issues.extend({"experiment_id": run_id, "reference": source if ".json" in files else None,
                       "reason": reason} for reason in problems)
        reports[run_id] = {
            "experiment_id": run_id, "scenario_id": scenario, "provenance": "archived collector log",
            "state": "unreadable" if envelope_error else "empty", "source_schema_version": version,
            "started_at": execution.get("started_at") if execution else None,
            "ended_at": execution.get("ended_at") if execution else None,
            "execution_outcome": execution.get("execution_outcome", "unconfirmed") if execution else None,
            "requested_events": execution.get("requested_events") if execution else None,
            "approved_configuration": ({key: execution.get(key) for key in
                                        ("approved_at", "target", "scenario_id", "requested_events",
                                         "collector", "tool_version")} if execution else None),
            "observed_events": len(events), "report_path": f"reports/{ordinal:04d}.json",
            "evidence": [{"path": path, "sha256": sha256(raw[path]).hexdigest()} for path in
                         (f"{prefix}/collector{suffix}" for suffix in files)],
            "issues": problems,
        }
        for index, event in enumerate(events):
            reference = f"{source}#/events/{index}"
            row, errors = _normalize(event, run_id, scenario, reference, missing)
            if envelope_error:
                errors.append(envelope_error)
            candidates.append((run_id, reference, row, errors))

    valid_by_run = {run_id: [] for run_id in reports}
    duplicates = 0
    for run_id, reference, row, errors in candidates:
        if row and _token(row["event_id"]) and id_counts[row["event_id"]] > 1:
            errors.append("duplicate event_id")
            duplicates += 1
        if errors:
            issues.extend({"experiment_id": run_id, "reference": reference, "reason": reason}
                          for reason in errors)
        else:
            normalized.append(row)
            valid_by_run[run_id].append(row)

    excluded_experiments = []
    feature_inputs = ("dest_port", "dest_ip", "protocol", "payload_size", "duration_ms")
    for run_id, report in reports.items():
        valid = valid_by_run[run_id]
        times = [row["timestamp"] for row in valid]
        outcomes = Counter(row["status"] for row in valid)
        total = report["observed_events"]
        if report["state"] != "unreadable" and total:
            report["state"] = "observed" if len(valid) == total and not report["issues"] else "partial"
        report.update(valid_events=len(valid), first_event_at=min(times, default=None),
                      last_event_at=max(times, default=None),
                      observed_destinations=sorted({row["dest_ip"] for row in valid if row["dest_ip"]}),
                      observed_destination_ports=sorted({row["dest_port"] for row in valid
                                                         if row["dest_port"] is not None}),
                      observed_event_types=dict(sorted(Counter(row["event_type"] for row in valid).items())),
                      **{status: outcomes[status] for status in sorted(OUTCOMES)})
        if not valid or report["state"] != "observed":
            reason = "incomplete experiment evidence" if total else "no usable event envelope or no events"
        elif report["execution_outcome"] in {"error", "unconfirmed"}:
            reason = "tracked execution did not confirm successful completion"
        elif report["requested_events"] is not None and report["requested_events"] != total:
            reason = "recorded event count does not match the approved request"
        elif any(row[key] is None for row in valid for key in feature_inputs):
            reason = "missing analytical feature inputs"
        else:
            features = extract(valid, run_id=run_id)
            analytical.append({"experiment_id": run_id, "scenario_id": report["scenario_id"],
                               "n_events": len(valid), **{key: getattr(features, key)
                                                          for key in FeatureVector.FEATURE_ORDER}})
            continue
        excluded_experiments.append({"experiment_id": run_id, "reason": reason})

    quality = {"schema_version": VERSION, "experiments": len(reports), "source_files": len(raw),
               "observed_events": len(candidates),
               "valid_events": len(normalized), "invalid_events": len(candidates) - len(normalized),
               "duplicate_events": duplicates, "missing_values": dict(sorted(missing.items())),
               "analytical_records": len(analytical), "empty": not normalized,
               "in_progress_excluded": sorted(excluded), "excluded_experiments": excluded_experiments,
               "issues": issues}
    return {"raw": raw, "reports": reports, "events": normalized, "analytics": analytical, "quality": quality}
