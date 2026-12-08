"""Raw -> normalized pipeline. Deterministic: the same raw input always yields byte-identical
events/labels files (the dataset card alone carries a generation date)."""
import argparse, collections, hashlib, json, pathlib, statistics, sys, datetime as dt
import pandas as pd
from jsonschema import Draft202012Validator, FormatChecker

from lab.scripts.labconfig import load_config, port_to_service, MEMBER1
from collection.parsers.pcap_parser import read_pcap
from collection.parsers.app_log_parser import read_app_log
from collection.normalization.flows import assemble_flows
from collection.normalization.timeutil import to_utc_iso, us_to_iso
from collection.normalization.leakage import find_leaks

SCHEMA_VERSION = "1.0.0"
SCHEMA_PATH = MEMBER1 / "schemas" / f"event_schema_v{SCHEMA_VERSION}.json"
GT_SCHEMA_PATH = MEMBER1 / "schemas" / f"ground_truth_schema_v{SCHEMA_VERSION}.json"
FIELDS = ["event_id", "timestamp_utc", "source_address", "destination_address", "source_port", "destination_port",
          "protocol", "event_type", "connection_state", "service", "duration", "packet_count", "byte_count",
          "auth_result", "http_status", "collection_source", "is_duplicate", "duplicate_of"]
INT_FIELDS = ["source_port", "destination_port", "packet_count", "byte_count", "http_status"]
CONTENT_KEYS = ["collection_source", "event_type", "timestamp_utc", "source_address", "source_port", "destination_address",
                "destination_port", "connection_state", "auth_result", "http_status", "packet_count", "byte_count"]


def load_schema():
    return json.loads(SCHEMA_PATH.read_text())


def model_feature_fields(schema=None):
    schema = schema or load_schema()
    return [k for k, v in schema["properties"].items() if v.get("x-model_feature")]


def _flow_events(raw, cfg, quarantine):
    packets, problems = read_pcap(raw / "capture.pcap")
    skipped = 0
    for pr in problems:
        if pr.get("kind") == "skipped":
            skipped += 1
        else:
            quarantine.append({"source": "pcap_lo", **pr})
    flows, orphans = assemble_flows(packets)
    svc = port_to_service(cfg)
    ev = [{"collection_source": "pcap_lo", "event_type": "tcp_flow", "timestamp_utc": us_to_iso(f["first"]),
           "source_address": f["client"][0], "source_port": f["client"][1],
           "destination_address": f["server"][0], "destination_port": f["server"][1], "protocol": "tcp",
           "connection_state": f["state"], "service": svc.get(f["server"][1], "unknown"),
           "duration": round((f["last"] - f["first"]) / 1e6, 6), "packet_count": f["packets"], "byte_count": f["bytes"],
           "auth_result": None, "http_status": None} for f in flows]
    return ev, {"packets": len(packets), "packet_problems": len(problems), "skipped_non_tcp": skipped, "orphan_packets": orphans}


def _app_events(raw, cfg, quarantine):
    recs, bad = read_app_log(raw / "target_app.log.jsonl")
    quarantine.extend(bad)
    ev = []
    for r in recs:
        try:
            ts = to_utc_iso(r["ts"])
            sport, dport = int(r["peer_port"]), int(r["local_port"])
        except (ValueError, TypeError) as exc:
            quarantine.append({"source": "target_app_log", "reason": str(exc), "raw": json.dumps(r)[:300]})
            continue
        ev.append({"collection_source": "target_app_log", "event_type": r["event"], "timestamp_utc": ts,
                   "source_address": r["peer_addr"], "source_port": sport,
                   "destination_address": r.get("local_addr", cfg["target_address"]), "destination_port": dport,
                   "protocol": "tcp", "connection_state": None, "service": r["service"], "duration": None,
                   "packet_count": None, "byte_count": None, "auth_result": r.get("auth_result"),
                   "http_status": r.get("http_status")})
    return ev


def assign_ids_and_flag_duplicates(events):
    events.sort(key=lambda e: (e["timestamp_utc"], e["collection_source"], e["source_port"], e["event_type"], e["destination_port"]))
    seen = {}
    for e in events:
        key = "|".join(str(e[k]) for k in CONTENT_KEYS)
        n = seen.setdefault(key, [])
        e["event_id"] = "evt_" + hashlib.sha1(f"{key}|{len(n)}".encode()).hexdigest()[:16]
        e["is_duplicate"], e["duplicate_of"] = bool(n), (n[0] if n else None)
        n.append(e["duplicate_of"] or e["event_id"])
    return events


def validate(events, quarantine):
    v = Draft202012Validator(load_schema(), format_checker=FormatChecker())
    good = []
    for e in events:
        errs = [x.message for x in v.iter_errors(e)]
        if not errs and e["event_type"] == "tcp_flow" and (e["connection_state"] is None or e["duration"] is None or e["packet_count"] is None or e["byte_count"] is None):
            errs = ["tcp_flow requires connection_state, duration, packet_count, byte_count"]
        if not errs and e["event_type"] == "auth_attempt" and e["auth_result"] is None:
            errs = ["auth_attempt requires auth_result"]
        if errs:
            quarantine.append({"source": e["collection_source"], "reason": "; ".join(errs), "raw": json.dumps(e)[:300]})
        else:
            good.append(e)
    return good


def to_frame(events):
    df = pd.DataFrame(events, columns=FIELDS)
    for c in INT_FIELDS:
        df[c] = df[c].astype("Int64")
    return df


def write_events(events, out):
    out.mkdir(parents=True, exist_ok=True)
    df = to_frame(events)
    df.to_csv(out / "events.csv", index=False, na_rep="", lineterminator="\n")
    (out / "events.json").write_text(json.dumps(events and [{k: e[k] for k in FIELDS} for e in events] or [], indent=1))
    feats = model_feature_fields()
    mo = df[~df["is_duplicate"]][["event_id"] + feats]
    mo.to_csv(out / "model_observations.csv", index=False, na_rep="", lineterminator="\n")
    (out / "model_observations.json").write_text(mo.astype(object).where(mo.notna(), None).to_json(orient="records", indent=1))
    return df


def run(session, raw_root=None, truth_root=None, out_root=None):
    from collection.normalization.labeling import label_events, run_summaries
    raw_root = pathlib.Path(raw_root or MEMBER1 / "data" / "raw")
    truth_root = pathlib.Path(truth_root or MEMBER1 / "data" / "ground_truth")
    out_root = pathlib.Path(out_root or MEMBER1 / "data" / "processed")
    raw, truth, out = raw_root / session, truth_root / session, out_root / session
    required = (raw / "target_app.log.jsonl", truth / "runs.jsonl")
    missing = [str(path) for path in required if not path.exists()]
    if missing:
        raise FileNotFoundError(
            f"Missing raw/truth files for session '{session}': {', '.join(missing)}. "
            "For sample data, replay the committed sample with "
            "'python -m collection.normalization.pipeline session_sample "
            "--raw-root data/samples/raw --truth-root data/samples/ground_truth "
            "--out-root data/samples/processed'."
        )
    cfg, quarantine = load_config(), []
    if (raw / "capture.pcap").is_file():
        flow_ev, flow_stats = _flow_events(raw, cfg, quarantine)
    else:
        flow_ev = []
        flow_stats = {"packets": 0, "packet_problems": 0, "skipped_non_tcp": 0,
                      "orphan_packets": 0, "capture_available": False}
    events = assign_ids_and_flag_duplicates(flow_ev + _app_events(raw, cfg, quarantine))
    events = validate(events, quarantine)
    df = write_events(events, out)
    (out / "quarantine.jsonl").write_text("".join(json.dumps(q, sort_keys=True) + "\n" for q in quarantine))
    runs = [json.loads(l) for l in (truth / "runs.jsonl").read_text().splitlines() if l.strip()]
    labels, unlabeled = label_events(events, runs)
    lab_df = pd.DataFrame(labels, columns=["event_id", "run_id", "scenario_id", "scenario_reference", "variant", "label"])
    lab_df.to_csv(truth / "event_labels.csv", index=False, lineterminator="\n")
    (truth / "event_labels.json").write_text(json.dumps(labels, indent=1))
    rs = run_summaries(events, labels, runs)
    rs.to_csv(out / "run_summaries.csv", index=False, lineterminator="\n")
    rl = pd.DataFrame([{"run_id": r["run_id"], "scenario_id": r["scenario_id"], "variant": r["variant"], "label": r["label"]} for r in runs]).sort_values("run_id")
    rl.to_csv(truth / "run_labels.csv", index=False, lineterminator="\n")
    meta = json.loads((raw / "session_meta.json").read_text()) if (raw / "session_meta.json").exists() else {}
    exp = sum(r["connection_attempts"] for r in runs)
    obs = int((df["event_type"] == "tcp_flow").sum())
    pcap_present = (raw / "capture.pcap").is_file()
    completeness = {"expected_flows_from_client_attempts": exp, "observed_flows": obs,
                    "missing_flows": exp - obs if pcap_present else None,
                    "kernel_packet_drops": meta.get("kernel_packet_drops"),
                    "complete": exp == obs and not meta.get("kernel_packet_drops") if pcap_present else False,
                    "capture_mode": meta.get("capture_mode", "pcap" if pcap_present else "unavailable"),
                    "limitation": None if pcap_present else "Packet capture was unavailable; only simulator application events were normalized."}
    card = build_card(session, df, lab_df, rl, quarantine, flow_stats, unlabeled, meta, rs, completeness)
    quality = build_quality_report(df, lab_df, rl, rs, quarantine, unlabeled, completeness)
    card["quality_report"] = quality
    card["quality_gate_passed"] = quality["passed"]
    (out / "dataset_card.json").write_text(json.dumps(card, indent=2))
    (out / "quality_report.json").write_text(json.dumps(quality, indent=2))
    return card


def build_card(session, df, lab_df, rl, quarantine, flow_stats, unlabeled, meta, rs, completeness):
    nn = {c: int(df[c].isna().sum()) for c in FIELDS}
    return {"dataset_version": f"{SCHEMA_VERSION}+{session}", "schema_version": SCHEMA_VERSION,
            "generation_date_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d"),
            "scenario_source": "Scenarios S0_BENIGN, S1_RECON, S2_FAILED_AUTH executed in the loopback lab (see lab/ and scenarios/)",
            "collection_method": meta.get("capture_method", "n/a") + ("; plus target application JSONL log" if flow_stats.get("capture_available", True) else ""),
            "events_total": int(len(df)), "events_non_duplicate": int((~df["is_duplicate"]).sum()),
            "duplicates_flagged": int(df["is_duplicate"].sum()), "quarantined_records": len(quarantine),
            "pcap_stats": flow_stats, "capture_completeness": completeness, "unlabeled_events": unlabeled,
            "events_by_type": df["event_type"].value_counts().to_dict(),
            "feature_list": model_feature_fields(), "missing_values_per_field": nn,
            "missing_value_note": "Nulls are structural: flow-only fields are null for application events and vice versa; see data dictionary.",
            "class_distribution_events": lab_df["label"].value_counts().to_dict(),
            "class_distribution_runs": rl["label"].value_counts().to_dict(),
            "variant_distribution_runs": rl["variant"].value_counts().to_dict(),
            "run_summaries_rows": int(len(rs)),
            "known_limitations": ["Synthetic loopback traffic from a Python simulator; not representative of real enterprise traffic.",
                                  "Software timestamps from a user-space capture; ordering accurate to ~ms, not NIC-level.",
                                  "Loopback has no packet loss, latency, MTU effects, or middleboxes.",
                                  "Single target, single client address (127.0.0.1): address fields carry no signal.",
                                  "destination_address of application events is the configured listen address.",
                                  "Payloads are not stored; packet headers truncated to 80 bytes."]}


def build_quality_report(df, lab_df, rl, rs, quarantine, unlabeled, completeness):
    """Machine-readable, fail-fast quality summary for replay/live dataset exports."""
    feature_fields = model_feature_fields()
    mo = df[~df["is_duplicate"]][["event_id"] + feature_fields]
    leak_findings = find_leaks(mo, load_schema())
    duplicate_count = int(df["is_duplicate"].sum())
    missing = {c: int(df[c].isna().sum()) for c in df.columns}
    run_counts = rl["label"].value_counts().to_dict()
    event_counts = lab_df["label"].value_counts().to_dict()
    issues = []
    if not completeness.get("complete"):
        issues.append("packet capture unavailable" if completeness.get("capture_mode") == "log-only" else "capture incompleteness")
    if unlabeled:
        issues.append(f"{unlabeled} unlabeled events")
    if duplicate_count:
        issues.append(f"{duplicate_count} duplicate observations flagged")
    if len(rl) != len(rs):
        issues.append("run summary/run label count mismatch")
    if set(lab_df["event_id"]) != set(df["event_id"]):
        issues.append("event label coverage mismatch")
    if leak_findings:
        issues.extend(leak_findings)
    if len(rl) < 60:
        issues.append("fewer than 60 independent executions")
    if set(run_counts) != {"benign", "reconnaissance", "failed_authentication"}:
        issues.append("missing scenario class")
    if any(v == 0 for v in run_counts.values()):
        issues.append("empty scenario class")

    numeric = rs.select_dtypes(include=["number"])
    variability = {c: {"minimum": None if numeric[c].dropna().empty else float(numeric[c].min()),
                                             "maximum": None if numeric[c].dropna().empty else float(numeric[c].max()),
                                             "unique": int(numeric[c].nunique(dropna=True))}
                                         for c in numeric.columns}

    baseline = _run_level_baseline(rs, rl)
    report = {
        "passed": not issues,
        "issues": issues,
        "events": int(len(df)),
        "independent_runs": int(len(rl)),
        "runs_per_class": run_counts,
        "events_per_class": event_counts,
        "runs_per_variant": rl["variant"].value_counts().to_dict(),
        "feature_count": len(feature_fields),
        "missing_values": missing,
        "duplicates": duplicate_count,
        "quarantined_records": int(len(quarantine)),
        "capture_completeness": completeness,
        "ground_truth_coverage": {"labeled_events": int(len(lab_df)), "unlabeled_events": int(unlabeled)},
        "leakage_findings": leak_findings,
        "run_summary_feature_variability": variability,
        "split_specification": {
                                  "method": "StratifiedGroupKFold or GroupKFold",
                                  "group_column": "run_id",
                                  "never_split": ["run_id"],
                                  "required_holdout": "entire runs; optional unseen-variant holdout"
        },
        "baseline_run_level_experiment": baseline
    }
    return report


def _run_level_baseline(rs, rl):
    """Diagnostic baseline; requires scikit-learn and never uses target columns as features."""
    try:
        from sklearn.compose import ColumnTransformer
        from sklearn.impute import SimpleImputer
        from sklearn.pipeline import Pipeline
        from sklearn.preprocessing import OneHotEncoder, StandardScaler
        from sklearn.linear_model import LogisticRegression
        from sklearn.model_selection import StratifiedGroupKFold
        from sklearn.metrics import precision_recall_fscore_support, confusion_matrix
    except ImportError:
        return {"executed": False, "reason": "scikit-learn is not installed"}

    merged = rs.merge(rl[["run_id", "label"]], on="run_id", validate="one_to_one")
    X = merged.drop(columns=["run_id", "label"])
    y = merged["label"]
    groups = merged["run_id"]
    if y.nunique() < 2:
        return {"executed": False, "reason": "run-level baseline requires at least two scenario classes"}
    if y.value_counts().min() < 2:
        return {"executed": False, "reason": "run-level baseline requires at least two runs in every scenario class"}
    numeric = X.select_dtypes(include=["number"]).columns.tolist()
    categorical = [c for c in X.columns if c not in numeric]

    numeric_pipe = Pipeline([("imputer", SimpleImputer(strategy="median")),
                                                   ("scale", StandardScaler())])
    transformers = [("numeric", numeric_pipe, numeric)]
    if categorical:
        transformers.append(("categorical", Pipeline([
                                  ("imputer", SimpleImputer(strategy="constant", fill_value="missing")),
                                  ("encode", OneHotEncoder(handle_unknown="ignore"))
        ]), categorical))

    pred = pd.Series(index=merged.index, dtype=object)
    splitter = StratifiedGroupKFold(n_splits=min(5, y.value_counts().min()), shuffle=True, random_state=1337)
    for train, test in splitter.split(X, y, groups):
        model = Pipeline([
                                  ("preprocess", ColumnTransformer(transformers)),
                                  ("classifier", LogisticRegression(max_iter=1000, random_state=1337))
        ])
        model.fit(X.iloc[train], y.iloc[train])
        pred.iloc[test] = model.predict(X.iloc[test])

    labels = sorted(y.unique())
    precision, recall, f1, support = precision_recall_fscore_support(y, pred, labels=labels, zero_division=0)
    cm = confusion_matrix(y, pred, labels=labels)
    return {
        "executed": True,
        "method": "StratifiedGroupKFold, 5 folds when possible",
        "labels": labels,
        "precision": {label: float(precision[i]) for i, label in enumerate(labels)},
        "recall": {label: float(recall[i]) for i, label in enumerate(labels)},
        "f1": {label: float(f1[i]) for i, label in enumerate(labels)},
        "support": {label: int(support[i]) for i, label in enumerate(labels)},
        "confusion_matrix": cm.tolist()
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("session")
    ap.add_argument("--raw-root"); ap.add_argument("--truth-root"); ap.add_argument("--out-root")
    a = ap.parse_args()
    print(json.dumps(run(a.session, a.raw_root, a.truth_root, a.out_root), indent=2))
