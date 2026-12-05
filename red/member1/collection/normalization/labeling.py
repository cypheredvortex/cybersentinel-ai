"""Ground-truth labeling (kept apart from observations) and run-level observation summaries."""
import bisect, collections, statistics
import pandas as pd
from collection.normalization.timeutil import to_utc_iso

GRACE_S = 0.25  # must stay below the 0.3 s inter-run gap so windows cannot overlap


def label_events(events, runs):
    """Match each event to a run by (source_port in run.client_ports) AND timestamp within the run window."""
    by_port = collections.defaultdict(list)
    for r in runs:
        for p in set(r["client_ports"]):
            by_port[p].append((r["start_utc"], r["end_utc"], r))
    labels, unlabeled = [], 0
    for e in events:
        cands = by_port.get(e["source_port"], [])
        inside = [r for s, t, r in cands if s <= e["timestamp_utc"] <= t]
        late = [(t, r) for s, t, r in cands if t < e["timestamp_utc"] <= _plus(t, GRACE_S)]  # capture-timestamp lag
        hit = inside[0] if inside else (max(late, key=lambda x: x[0])[1] if late else None)
        if hit is None:
            unlabeled += 1
            continue
        labels.append({"event_id": e["event_id"], "run_id": hit["run_id"], "scenario_id": hit["scenario_id"],
                       "scenario_reference": f"{hit['scenario_id']}/{hit['variant']}", "variant": hit["variant"], "label": hit["label"]})
    return labels, unlabeled


def _plus(iso, seconds):
    import datetime as dt
    d = dt.datetime.strptime(iso, "%Y-%m-%dT%H:%M:%S.%fZ") + dt.timedelta(seconds=seconds)
    return d.strftime("%Y-%m-%dT%H:%M:%S.") + f"{d.microsecond:06d}Z"


def run_summaries(events, labels, runs=None):
    """Observation-only aggregates per run (run_id is an opaque key; labels live in ground_truth/)."""
    run_of = {l["event_id"]: l["run_id"] for l in labels}
    groups = collections.defaultdict(list)
    for e in events:
        if not e["is_duplicate"] and e["event_id"] in run_of:
            groups[run_of[e["event_id"]]].append(e)
    rows = []
    run_ids = sorted(set(r["run_id"] for r in runs) if runs else set(groups))
    for rid in run_ids:
        g = groups[rid]
        fl = [e for e in g if e["event_type"] == "tcp_flow"]
        au = [e for e in g if e["event_type"] == "auth_attempt"]
        ts = sorted(e["timestamp_utc"] for e in g)
        if ts:
            import datetime as dt
            f = lambda s: dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ")
            span = max((f(ts[-1]) - f(ts[0])).total_seconds(), 0.001)
        else:
            span = None
        flows_per_second = round(len(fl) / span, 3) if span else None
        observed_span = round(span, 3) if span else None
        rows.append({"run_id": rid, "n_flows": len(fl), "n_distinct_dst_ports": len({e["destination_port"] for e in fl}),
                     "n_rejected_flows": sum(e["connection_state"] == "rejected" for e in fl),
                     "rejected_ratio": round(sum(e["connection_state"] == "rejected" for e in fl) / len(fl), 4) if fl else None,
                     "mean_flow_duration_s": round(statistics.fmean(e["duration"] for e in fl), 6) if fl else None,
                     "total_payload_bytes": sum(e["byte_count"] for e in fl) if fl else 0,
                     "n_auth_attempts": len(au), "n_auth_failures": sum(e["auth_result"] == "failure" for e in au),
                     "n_auth_successes": sum(e["auth_result"] == "success" for e in au),
                     "n_http_errors": sum((e["http_status"] or 0) >= 400 and e["event_type"] == "http_request" for e in g),
                     "observed_span_s": observed_span, "flows_per_second": flows_per_second})
    return pd.DataFrame(rows)
