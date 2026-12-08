"""Local, standard-library operator UI for Red Team Member 1.

Run from red/member1 with ``python operator_app.py``. The server binds only to
127.0.0.1 and only reads/writes within this member's data directory.
"""
from __future__ import annotations

import csv
import datetime as dt
import html
import http.server
import json
import os
import pathlib
import re
import shutil
import socket
import sys
import subprocess
import threading
import urllib.parse
import uuid
import webbrowser

ROOT = pathlib.Path(__file__).resolve().parent
DATA = ROOT / "data"
RAW, TRUTH, PROCESSED = DATA / "raw", DATA / "ground_truth", DATA / "processed"
EXPORTS = DATA / "exports"
sys.path.insert(0, str(ROOT))

SCENARIOS = {
    "S0_BENIGN": {"name": "Benign baseline", "label": "benign", "tone": "good",
        "description": "Routine simulated web requests, health checks and synthetic login activity.",
        "observations": "Established TCP flows, HTTP requests and occasional successful authentication."},
    "S1_RECON": {"name": "Reconnaissance", "label": "reconnaissance", "tone": "warn",
        "description": "Bounded port probes and simulator banner checks against 127.0.0.1 only.",
        "observations": "Destination-port variety, rejected connections and service-probe flows."},
    "S2_FAILED_AUTH": {"name": "Failed authentication", "label": "failed_authentication", "tone": "bad",
        "description": "Bounded login attempts using only the simulator's synthetic accounts.",
        "observations": "Authentication failures, HTTP errors and connection behavior."}}
SESSION_RE = re.compile(r"^[A-Za-z0-9_-]{1,100}$")
TASKS = {}
TASK_LOCK = threading.Lock()
LIVE_RUN_TIMEOUT_SECONDS = 1800


def read_json(path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def rows(path):
    try:
        with path.open(newline="", encoding="utf-8-sig") as f:
            return list(csv.DictReader(f))
    except OSError:
        return []


def readiness_blockers(checks):
    service_checks = [
        check for check in checks
        if check["check"].startswith("service_") and check["check"].endswith("_reachable_on_loopback")
    ]
    failed = [
        check for check in checks
        if check.get("required", True) and not check["passed"] and check not in service_checks
    ]
    occupied = [check for check in service_checks if check["passed"]]
    return failed, occupied


def sessions():
    found = []
    for base, kind in ((PROCESSED, "processed"), (DATA / "samples" / "processed", "replay sample")):
        if not base.exists():
            continue
        for p in base.iterdir():
            if not p.is_dir() or not (p / "events.csv").is_file():
                continue
            card = read_json(p / "dataset_card.json", {}) or {}
            quality = read_json(p / "quality_report.json", {}) or {}
            metadata_path = RAW / p.name / "session_meta.json"
            if not metadata_path.is_file(): metadata_path = DATA / "samples" / "raw" / p.name / "session_meta.json"
            metadata = read_json(metadata_path, {}) or {}
            if kind == "replay sample":
                method = "replay sample"
            elif p.name.startswith("gui_replay_"):
                method = "trace replay"
            elif p.name.startswith("gui_live_") or metadata.get("approved_by"):
                method = "controlled execution"
            else:
                method = kind
            labels = rows(TRUTH / p.name / "run_labels.csv") or rows(DATA / "samples" / "ground_truth" / p.name / "run_labels.csv")
            ev = rows(p / "events.csv")
            time_distribution = {}
            for event in ev:
                stamp = event.get("timestamp_utc", "")
                if len(stamp) >= 16 and stamp[14:16].isdigit():
                    minute = int(stamp[14:16])
                    bucket = stamp[:14] + f"{minute // 10 * 10:02d}Z"
                    time_distribution[bucket] = time_distribution.get(bucket, 0) + 1
            run_stamp = re.match(r"^gui_(?:replay|live)_(\d{8}T\d{6}Z)", p.name)
            sort_date = (run_stamp.group(1) if run_stamp else
                         metadata.get("started_utc") or card.get("generation_date_utc", ""))
            found.append({"id": p.name, "kind": method, "capture_mode": metadata.get("capture_mode", "pcap" if (RAW / p.name / "capture.pcap").is_file() else None), "path": p, "events": len(ev),
                          "runs": len(labels), "date": card.get("generation_date_utc", ""),
                          "quality": quality.get("passed"), "card": card, "report": quality,
                          "time_distribution": time_distribution, "sort_date": sort_date})
    return sorted(found, key=lambda s: (s["sort_date"], s["id"]), reverse=True)


def session_data(name):
    if not SESSION_RE.fullmatch(name):
        raise ValueError("Invalid experiment identifier.")
    candidates = [PROCESSED / name, DATA / "samples" / "processed" / name]
    p = next((x for x in candidates if (x / "events.csv").is_file()), None)
    if p is None:
        raise FileNotFoundError("No processed event dataset is available for that experiment.")
    truth_paths = [TRUTH / name, DATA / "samples" / "ground_truth" / name]
    t = next((x for x in truth_paths if x.is_dir()), None)
    return p, t


def lab_info():
    from lab.scripts.labconfig import load_config
    cfg = load_config()
    try:
        from lab.scripts.isolation import check
        result = check(cfg, capture_required=False)
        checks = result.get("checks", [])
    except Exception as exc:
        checks = [{"check": "environment validation", "passed": False, "detail": str(exc)}]
    for name, service in cfg.get("services", {}).items():
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.settimeout(0.25)
        try:
            reachable = client.connect_ex((cfg["target_address"], int(service["port"]))) == 0
        except OSError:
            reachable = False
        finally:
            client.close()
        checks.append({"check": f"service_{name}_reachable_on_loopback", "passed": reachable, "required": False,
                       "detail": f"{cfg['target_address']}:{service['port']} {'reachable' if reachable else 'not listening'}"})
    for name, path in (("raw_directory", RAW), ("ground_truth_directory", TRUTH), ("processed_directory", PROCESSED)):
        ok = path.is_dir() and os.access(path, os.R_OK | os.W_OK)
        checks.append({"check": f"{name}_read_write", "passed": ok,
                       "detail": f"{path.relative_to(ROOT)} {'read/write available' if ok else 'missing or not writable'}"})
    capture_ready = sys.platform.startswith("linux") and any(
        c["check"] == "packet_capture_available" and c["passed"] for c in checks)
    for item in checks:
        if item["check"] == "packet_capture_available":
            item["required"] = False
            if not item["passed"]:
                item["detail"] = item["detail"].replace("use replay of data/samples instead", "log-only simulator execution remains available")
    execution_mode = "pcap" if capture_ready else "log-only"
    failed, occupied = readiness_blockers(checks)
    return {"config": cfg, "checks": checks,
            "all_passed": not failed and not occupied,
            "live_supported": True,
            "capture_available": hasattr(socket, "AF_PACKET"),
            "capture_ready": capture_ready,
            "execution_mode": execution_mode,
            "python": sys.version.split()[0],
            "sources": ["loopback packet capture (AF_PACKET; Linux only)", "target application JSONL", "committed replay artifacts"]}


def scenario_catalogue():
    catalogue = read_json(ROOT / "handoff" / "scenario_catalogue.json", {}) or {}
    variants = {x.get("scenario_id"): x.get("variants", []) for x in catalogue.get("scenarios", [])}
    return {sid: {**scenario, "variants": variants.get(sid, [])} for sid, scenario in SCENARIOS.items()}


def overview():
    ss = sessions()
    export_items = []
    if EXPORTS.is_dir():
        export_items = [{"name": p.name, "size": p.stat().st_size,
                         "modified": dt.datetime.fromtimestamp(p.stat().st_mtime, dt.timezone.utc).isoformat()}
                        for p in sorted(EXPORTS.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True) if p.is_file()]
    ev_total = sum(s["events"] for s in ss)
    validated = sum(s["quality"] is True for s in ss)
    timeline = []
    for s in ss:
        timeline.append({"id": s["id"], "date": s["date"], "events": s["events"], "runs": s["runs"], "kind": s["kind"], "quality": s["quality"]})
    preferred = ss[0] if ss else None
    dist = preferred["card"].get("class_distribution_events", {}) if preferred else {}
    types = preferred["card"].get("events_by_type", {}) if preferred else {}
    return {"lab_status": "Evidence indexed" if ss else "No processed data", "isolated": "Configured target: 127.0.0.1 / loopback",
            "scenario_count": len(SCENARIOS), "experiments": len(ss), "events": ev_total,
            "datasets": len(ss), "validated": validated, "recent": preferred["id"] if preferred else None,
            "distribution": dist, "event_types": types, "timeline": timeline, "exports": export_items,
            "sessions": [{k: v for k, v in s.items() if k in ("id", "kind", "events", "runs", "date", "quality", "card", "report", "time_distribution")} for s in ss]}


def current_events(name, scenario=None, event_type=None, query="", page=1, page_size=100,
                   source=None, time_from=None, time_to=None, sort="timestamp_utc", direction="desc"):
    p, t = session_data(name)
    ev, labels = rows(p / "events.csv"), rows(t / "event_labels.csv") if t else []
    if not labels:
        labels = rows(t / "event_labels.csv") if t else []
    by_id = {x.get("event_id"): x for x in labels}
    runs_path = t / "runs.jsonl" if t else None
    manifests = {}
    if runs_path and runs_path.is_file():
        for line in runs_path.read_text(encoding="utf-8").splitlines():
            try:
                run = json.loads(line)
                manifests[run.get("run_id")] = run
            except ValueError:
                continue
    merged = []
    q = query.casefold()
    for e in ev:
        label = by_id.get(e.get("event_id"), {})
        manifest = manifests.get(label.get("run_id"), {})
        e.update({"scenario_id": label.get("scenario_id", ""), "label": label.get("label", ""),
                  "run_id": label.get("run_id", ""), "scenario_reference": label.get("scenario_reference", ""),
                  "ground_truth_source": "event_labels.csv joined by event_id" if label else "No matching ground-truth record",
                  "labeling_rationale": f"Execution manifest: {manifest.get('scenario_id', '')}/{manifest.get('variant', '')}; event-level analyst rationale is not recorded." if manifest else "No matching run manifest."})
        if scenario and e["scenario_id"] != scenario: continue
        if event_type and e.get("event_type") != event_type: continue
        if source and source not in e.get("collection_source", ""): continue
        if time_from and e.get("timestamp_utc", "") < time_from: continue
        if time_to and e.get("timestamp_utc", "") > time_to: continue
        if q and q not in json.dumps(e, ensure_ascii=False).casefold(): continue
        merged.append(e)
    if sort not in {"timestamp_utc", "source_address", "destination_port", "event_type", "scenario_id"}:
        sort = "timestamp_utc"
    merged.sort(key=lambda e: int(e.get(sort) or -1) if sort == "destination_port" else e.get(sort, ""), reverse=direction != "asc")
    types = sorted({e.get("event_type", "") for e in ev if e.get("event_type")})
    total = len(merged)
    page = max(1, int(page))
    start = max(0, page - 1) * page_size
    return {"items": merged[start:start + page_size], "total": total, "page": page,
            "pages": max(1, (total + page_size - 1) // page_size), "types": types, "session": name}


def raw_event_detail(name, event_id):
    if not re.fullmatch(r"evt_[0-9a-f]{16}", event_id):
        raise ValueError("Invalid event identifier.")
    processed, _ = session_data(name)
    event = next((e for e in rows(processed / "events.csv") if e.get("event_id") == event_id), None)
    if event is None:
        raise FileNotFoundError("Event was not found in the selected experiment.")
    candidates = [RAW / name, DATA / "samples" / "raw" / name]
    raw_dir = next((p for p in candidates if p.is_dir()), None)
    if raw_dir is None:
        raise FileNotFoundError("Raw evidence is unavailable for this processed event.")
    if event.get("collection_source") == "target_app_log":
        from collection.parsers.app_log_parser import read_app_log
        path = raw_dir / "target_app.log.jsonl"
        if not path.is_file():
            raise FileNotFoundError("Application JSONL evidence is unavailable.")
        records, _ = read_app_log(path)
        matches = [r for r in records if r.get("peer_port") == int(event["source_port"])
                   and r.get("local_port") == int(event["destination_port"])
                   and r.get("event") == event.get("event_type")]
        if matches:
            target_ts = event.get("timestamp_utc", "")
            exact = [r for r in matches if str(r.get("ts", "")).replace("+00:00", "Z") == target_ts]
            matches = exact or matches
        return {"event": event, "source_file": "target_app.log.jsonl", "match_method": "source port + destination port + event type + timestamp when available",
                "raw_record_count": len(matches), "raw_records": matches[:20], "truncated": len(matches) > 20}
    if event.get("collection_source") == "pcap_lo":
        from collection.parsers.pcap_parser import read_pcap
        path = raw_dir / "capture.pcap"
        if not path.is_file():
            raise FileNotFoundError("Packet capture evidence is unavailable.")
        packets, problems = read_pcap(path)
        import datetime as datetime_module
        stamp = datetime_module.datetime.fromisoformat(event["timestamp_utc"].replace("Z", "+00:00")).timestamp()
        start_us, end_us = stamp * 1_000_000, (stamp + float(event.get("duration") or 0) + 0.02) * 1_000_000
        matches = [p for p in packets if p["src"] == event["source_address"] and p["dst"] == event["destination_address"]
                   and p["sport"] == int(event["source_port"]) and p["dport"] == int(event["destination_port"])
                   and start_us <= p["ts_us"] <= end_us]
        for packet in matches:
            packet["timestamp_utc"] = datetime_module.datetime.fromtimestamp(packet["ts_us"] / 1_000_000, datetime_module.timezone.utc).isoformat().replace("+00:00", "Z")
        return {"event": event, "source_file": "capture.pcap", "match_method": "TCP 5-tuple and normalized event time window",
                "raw_record_count": len(matches), "raw_records": matches[:50], "truncated": len(matches) > 50,
                "parse_warnings": len(problems)}
    return {"event": event, "source_file": None, "match_method": "No raw source mapping for this collector.",
            "raw_record_count": 0, "raw_records": [], "truncated": False}


def run_replay(task_id):
    name = "gui_replay_" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "_" + uuid.uuid4().hex[:6]
    raw_src, gt_src = DATA / "samples" / "raw" / "session_sample", DATA / "samples" / "ground_truth" / "session_sample"
    raw_dst, gt_dst = RAW / name, TRUTH / name
    with TASK_LOCK:
        TASKS[task_id].update(status="running", stage="Copying immutable replay inputs", experiment=name, method="trace replay")
    try:
        raw_dst.mkdir(parents=True, exist_ok=False)
        shutil.copytree(gt_src, gt_dst, dirs_exist_ok=False)
        for source in raw_src.iterdir():
            if source.is_file(): shutil.copy2(source, raw_dst / source.name)
        metadata_path = raw_dst / "session_meta.json"
        replay_meta = read_json(metadata_path, {}) or {}
        source_capture_method = replay_meta.get("capture_method", "not recorded")
        replay_started = dt.datetime.now(dt.timezone.utc).isoformat()
        replay_meta.update({"started_utc": replay_started, "replay_started_utc": replay_started,
                            "operation_method": "trace replay", "source_session": "session_sample",
                            "source_capture_method": source_capture_method, "traffic_generated": False,
                            "capture_method": "replay of committed PCAP and application log; no new capture taken"})
        metadata_path.write_text(json.dumps(replay_meta, indent=2), encoding="utf-8")
        with TASK_LOCK: TASKS[task_id].update(stage="Existing pipeline: parse → normalize → label → validate")
        from collection.normalization.pipeline import run
        card = run(name)
        with TASK_LOCK: TASKS[task_id].update(status="complete", stage="Replay pipeline complete", card=card)
    except Exception as exc:
        with TASK_LOCK: TASKS[task_id].update(status="error", stage="Replay failed", error=f"{type(exc).__name__}: {exc}")


def run_live(task_id, scenario, operator):
    name = "gui_live_" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "_" + uuid.uuid4().hex[:6]
    from lab.scripts.run_lab import build_plan
    ordered = scenario is None
    planned = build_plan(1337, 5 if ordered else 1, scenario, ordered_scenarios=ordered)
    order = list(SCENARIOS) if ordered else [scenario]
    scenario_progress = []
    for sid in order:
        total = sum(item["scenario_id"] == sid for item in planned)
        scenario_progress.append({"id": sid, "name": SCENARIOS[sid]["name"],
                                  "runs_planned": total, "runs_completed": 0, "status": "waiting"})
    with TASK_LOCK:
        TASKS[task_id].update(status="running", stage="Checking simulator readiness and loopback isolation", experiment=name,
                              method="controlled execution", capture_mode=None, scenario=scenario, operator=operator,
                              runs_completed=0, runs_planned=len(planned), scenario_progress=scenario_progress)
    try:
        if scenario is not None and scenario not in SCENARIOS:
            raise ValueError("Scenario is not in the approved Member 1 catalogue.")
        readiness = lab_info()
        capture_mode = readiness["execution_mode"]
        from lab.scripts.isolation import check
        preflight = check(capture_required=capture_mode == "pcap")
        if not preflight.get("all_passed"):
            raise RuntimeError("Live isolation preflight failed: " + json.dumps(preflight.get("checks", [])))
        failed, occupied = readiness_blockers(readiness["checks"])
        if failed or occupied:
            raise RuntimeError("Live readiness check failed: " + json.dumps(failed + occupied))
        sleep_scale = 0.1 if ordered else 1.0
        with TASK_LOCK:
            TASKS[task_id].update(
                stage=f"Running approved {scenario or 'full scenario catalogue'} on the loopback simulator ({capture_mode})",
                capture_mode=capture_mode, sleep_scale=sleep_scale)
        command = [sys.executable, "-m", "lab.scripts.run_lab", "--session", name]
        if scenario:
            command.extend(["--scenario", scenario])
        command.extend(["--reps", "1" if scenario else "5", "--seed", "1337", "--approved-by", operator])
        command.extend(["--capture-mode", capture_mode])
        if ordered:
            command.extend(["--ordered-scenarios", "--sleep-scale", str(sleep_scale)])
        process = subprocess.Popen(command, cwd=ROOT, text=True, encoding="utf-8", errors="replace",
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=1)
        watchdog_expired = threading.Event()

        def stop_timed_out_process():
            watchdog_expired.set()
            process.kill()

        watchdog = threading.Timer(LIVE_RUN_TIMEOUT_SECONDS, stop_timed_out_process)
        output_lines = []
        watchdog.start()
        try:
            for line in process.stdout:
                output_lines.append(line)
                started = re.search(r"RUN_STARTED (\d+)/(\d+) (.+)", line)
                if started:
                    scenario_id, variant = started.group(3).split("/", 1)
                    with TASK_LOCK:
                        stages = TASKS[task_id].get("scenario_progress", [])
                        active = False
                        for stage in stages:
                            if stage["id"] == scenario_id:
                                stage["status"] = "running"
                                active = True
                            elif not active and stage["status"] != "complete":
                                stage["status"] = "complete"
                                stage["runs_completed"] = stage["runs_planned"]
                        TASKS[task_id].update(
                            stage=f"Running {SCENARIOS.get(scenario_id, {}).get('name', scenario_id)} / {variant}",
                            active_scenario=scenario_id, scenario_progress=stages)
                progress = re.search(r"RUN_PROGRESS (\d+)/(\d+) (.+)", line)
                if progress:
                    completed, total = int(progress.group(1)), int(progress.group(2))
                    scenario_id, variant = progress.group(3).split("/", 1)
                    with TASK_LOCK:
                        stages = TASKS[task_id].get("scenario_progress", [])
                        active = False
                        for stage in stages:
                            if stage["id"] == scenario_id:
                                stage["status"] = "running"
                                stage["runs_completed"] += 1
                                active = True
                            elif not active and stage["status"] != "complete":
                                stage["status"] = "complete"
                                stage["runs_completed"] = stage["runs_planned"]
                        TASKS[task_id].update(
                            stage=f"Run {completed}/{total} - {SCENARIOS.get(scenario_id, {}).get('name', scenario_id)} / {variant}",
                            active_scenario=scenario_id, runs_completed=completed,
                            runs_planned=total, scenario_progress=stages)
            return_code = process.wait()
        finally:
            watchdog.cancel()
        output_text = "".join(output_lines)
        if watchdog_expired.is_set():
            raise TimeoutError("Live run exceeded the 30-minute safety timeout; the orchestrator was stopped.")
        if return_code != 0:
            detail = (output_text or f"orchestrator exit code {return_code}").strip()
            raise RuntimeError(detail[-4000:])
        with TASK_LOCK:
            stages = TASKS[task_id].get("scenario_progress", [])
            for stage in stages:
                stage.update(status="complete", runs_completed=stage["runs_planned"])
            TASKS[task_id].update(stage="Processing captured evidence through the existing pipeline",
                                  scenario_progress=stages)
        from collection.normalization.pipeline import run
        card = run(name)
        with TASK_LOCK:
            stages = TASKS[task_id].get("scenario_progress", [])
            for stage in stages:
                stage.update(status="complete", runs_completed=stage["runs_planned"])
            TASKS[task_id].update(status="complete", stage="Controlled local simulation and processing complete",
                                  runs_completed=len(planned), runs_planned=len(planned),
                                  scenario_progress=stages, card=card, method="controlled execution", capture_mode=capture_mode, operator=operator,
                                  scenario=scenario, output=output_text[-4000:])
    except Exception as exc:
        with TASK_LOCK:
            stages = TASKS[task_id].get("scenario_progress", [])
            for stage in stages:
                if stage["status"] == "running":
                    stage["status"] = "error"
                elif stage["status"] == "waiting":
                    stage["status"] = "skipped"
            TASKS[task_id].update(status="error", stage="Controlled execution stopped",
                                  scenario_progress=stages, error=f"{type(exc).__name__}: {exc}",
                                  method="controlled execution", scenario=scenario)


def export_session(name, kind):
    p, t = session_data(name)
    if kind not in {"events.csv", "events.json", "model_observations.csv", "model_observations.json", "run_summaries.csv", "quality_report.json", "dataset_card.json", "event_labels.csv", "run_labels.csv", "runs.jsonl", "capture.pcap", "target_app.log.jsonl", "session_meta.json", "isolation_report.json"}:
        raise ValueError("Unsupported evidence file.")
    candidates = [p / kind, (t / kind if t else p / "__absent__"), RAW / name / kind,
                  DATA / "samples" / "raw" / name / kind]
    src = next((x for x in candidates if x.is_file()), None)
    if src is None: raise FileNotFoundError(f"{kind} is not available for {name}.")
    EXPORTS.mkdir(parents=True, exist_ok=True)
    dest = EXPORTS / f"{name}_{kind}"
    shutil.copy2(src, dest)
    return dest


def make_report(name):
    p, t = session_data(name)
    card, q = read_json(p / "dataset_card.json", {}) or {}, read_json(p / "quality_report.json", {}) or {}
    from lab.scripts.labconfig import load_config
    cfg = load_config()
    runs = rows(t / "run_labels.csv") if t else []
    is_replay = name.startswith("gui_replay_") or DATA / "samples" / "processed" / name == p
    meta = read_json(RAW / name / "session_meta.json", {}) or {}
    method = "Trace replay of committed sample evidence; no network traffic generated." if is_replay else "Controlled loopback collection (see session metadata and isolation report)."
    started = meta.get("started_utc", "not recorded")
    ended = meta.get("ended_utc", "not recorded")
    service_ports = ", ".join("{}:{}".format(k, v["port"]) for k, v in cfg["services"].items())
    raw_dir = RAW / name if (RAW / name).is_dir() else DATA / "samples" / "raw" / name
    evidence_files = sorted(x.name for x in raw_dir.iterdir() if x.is_file()) if raw_dir.is_dir() else []
    dist = {}
    for r in runs: dist[r.get("label", "unknown")] = dist.get(r.get("label", "unknown"), 0) + 1
    title = html.escape(name)
    body = f"""<!doctype html><meta charset='utf-8'><title>Experiment {title}</title>
<style>body{{font:16px system-ui;max-width:900px;margin:48px auto;color:#dbe4f1;background:#0a1020}}h1,h2{{color:#70e1d2}}section{{padding:20px;background:#111b2e;border:1px solid #27344b;border-radius:12px;margin:16px 0}}code{{color:#70e1d2}}</style>
<h1>CyberSentinel · Experiment report</h1><section><h2>Identification</h2><p>ID: <code>{title}</code></p><p>Generated: {dt.datetime.now(dt.timezone.utc).isoformat()}</p><p>Dataset date: {html.escape(str(card.get('generation_date_utc','unknown')))}</p></section>
<section><h2>Scenario and method</h2><p>{html.escape(method)}</p><p>Scenario classes present: {html.escape(', '.join(sorted({r.get('scenario_id','') for r in runs}) or ['not recorded']))}</p><p>Lab configuration: target {html.escape(cfg['target_address'])}; network {html.escape(cfg['authorized_network'])}; ports {cfg['authorized_port_range'][0]}–{cfg['authorized_port_range'][1]}; service ports {html.escape(service_ports)}.</p><p>Execution window: {html.escape(str(started))} to {html.escape(str(ended))}</p><p>Sources: pcap headers and simulator application JSONL (see collection method in dataset card).</p><p>Capture method: {html.escape(str(meta.get('capture_method', card.get('collection_method', 'not recorded'))))}</p></section>
<section><h2>Results</h2><p>Events: {int(card.get('events_total',0))} · Runs: {int(card.get('run_summaries_rows',len(runs)))} · Quarantined: {int(card.get('quarantined_records',0))}</p><p>Ground-truth run distribution: {html.escape(json.dumps(dist))}</p><p>Quality gate: {'PASSED' if q.get('passed') else 'NOT PASSED'} · Issues: {html.escape('; '.join(q.get('issues',[])) or 'none')}</p></section>
<section><h2>Generated evidence</h2><p>Experiment files under data/raw/{html.escape(name)}: {html.escape(', '.join(evidence_files) or 'no raw source directory')}.</p><p>Processed outputs: events.csv, events.json, model_observations.csv, model_observations.json, run_summaries.csv, dataset_card.json and quality_report.json. Ground truth: run manifest and event/run label exports under data/ground_truth/{html.escape(name)}.</p></section>
<section><h2>Limitations</h2><ul>{''.join('<li>'+html.escape(x)+'</li>' for x in card.get('known_limitations',[]))}</ul><p>Raw evidence remains unchanged. Labels are stored separately from model features.</p></section>"""
    EXPORTS.mkdir(parents=True, exist_ok=True)
    dest = EXPORTS / f"{name}_experiment_report.html"
    dest.write_text(body, encoding="utf-8")
    return dest


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "CyberSentinelOperator/1.0"
    def log_message(self, fmt, *args): pass
    def send_json(self, value, status=200):
        payload = json.dumps(value, ensure_ascii=False, default=str).encode()
        self.send_response(status); self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload))); self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff"); self.end_headers(); self.wfile.write(payload)
    def body(self):
        n = int(self.headers.get("Content-Length", "0"))
        if n > 100_000: raise ValueError("Request body is too large.")
        return json.loads(self.rfile.read(n) or b"{}")
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        try:
            if u.path == "/":
                data = (ROOT / "operator_ui.html").read_bytes()
                self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
            elif u.path == "/api/overview": self.send_json(overview())
            elif u.path == "/api/lab": self.send_json(lab_info())
            elif u.path == "/api/scenarios": self.send_json(scenario_catalogue())
            elif u.path == "/api/datasets": self.send_json(overview()["sessions"])
            elif u.path == "/api/events": self.send_json(current_events(
                q.get("session", ["session_main"])[0], q.get("scenario", [""])[0],
                q.get("type", [""])[0], q.get("q", [""])[0], int(q.get("page", ["1"])[0]),
                source=q.get("source", [""])[0], time_from=q.get("from", [""])[0],
                time_to=q.get("to", [""])[0], sort=q.get("sort", ["timestamp_utc"])[0],
                direction=q.get("direction", ["desc"])[0]))
            elif u.path.startswith("/api/raw/"):
                parts = u.path.split("/")
                if len(parts) != 5: raise ValueError("Expected experiment and event identifiers.")
                self.send_json(raw_event_detail(urllib.parse.unquote(parts[3]), urllib.parse.unquote(parts[4])))
            elif u.path.startswith("/api/task/"):
                with TASK_LOCK: task = TASKS.get(u.path.rsplit("/", 1)[-1])
                self.send_json(task or {"status": "unknown"}, 200 if task else 404)
            elif u.path.startswith("/download/"):
                fname = pathlib.PurePosixPath(u.path.removeprefix("/download/")).name
                target = (EXPORTS / fname).resolve()
                if target.parent != EXPORTS.resolve() or not target.is_file(): raise FileNotFoundError("Export not found.")
                data = target.read_bytes(); self.send_response(200); self.send_header("Content-Type", "application/octet-stream"); self.send_header("Content-Disposition", f'attachment; filename="{fname}"'); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
            else: self.send_json({"error": "Not found"}, 404)
        except (ValueError, FileNotFoundError, OSError, ImportError) as exc: self.send_json({"error": str(exc)}, 400)
    def do_POST(self):
        try:
            origin = self.headers.get("Origin")
            host = self.headers.get("Host", "")
            if origin and urllib.parse.urlparse(origin).netloc != host:
                raise ValueError("Cross-origin actions are not accepted by the local operator UI.")
            data = self.body(); path = urllib.parse.urlparse(self.path).path
            if path == "/api/validate": self.send_json(lab_info())
            elif path == "/api/replay":
                tid = uuid.uuid4().hex[:12]
                with TASK_LOCK: TASKS[tid] = {"status": "queued", "stage": "Waiting", "experiment": None, "method": "trace replay"}
                threading.Thread(target=run_replay, args=(tid,), daemon=True).start()
                self.send_json({"task_id": tid}, 202)
            elif path == "/api/live":
                scenario, operator = str(data.get("scenario", "")), str(data.get("operator", "")).strip()
                if scenario == "ALL": scenario = None
                if scenario is not None and scenario not in SCENARIOS:
                    raise ValueError("Select one of the approved Member 1 scenarios or the full approved plan.")
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._'()-]{0,79}", operator):
                    raise ValueError("Enter an operator name (1–80 letters, numbers, spaces or . _ ' ( ) -).")
                readiness = lab_info()
                failed, busy = readiness_blockers(readiness["checks"])
                if failed or busy:
                    raise ValueError("Live simulator readiness failed: " + json.dumps(failed + busy))
                tid = uuid.uuid4().hex[:12]
                with TASK_LOCK: TASKS[tid] = {"status": "queued", "stage": "Waiting", "experiment": None, "method": "controlled execution", "capture_mode": readiness["execution_mode"], "scenario": scenario, "operator": operator}
                threading.Thread(target=run_live, args=(tid, scenario, operator), daemon=True).start()
                self.send_json({"task_id": tid}, 202)
            elif path == "/api/export":
                dest = export_session(str(data.get("session", "")), str(data.get("file", "")))
                self.send_json({"filename": dest.name, "url": "/download/" + urllib.parse.quote(dest.name)})
            elif path == "/api/report":
                dest = make_report(str(data.get("session", "")))
                self.send_json({"filename": dest.name, "url": "/download/" + urllib.parse.quote(dest.name)})
            else: self.send_json({"error": "Not found"}, 404)
        except (ValueError, FileNotFoundError, OSError, ImportError) as exc: self.send_json({"error": str(exc)}, 400)


def main():
    import argparse
    ap = argparse.ArgumentParser(description="CyberSentinel Member 1 local operator UI")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--no-browser", action="store_true")
    args = ap.parse_args()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"CyberSentinel Member 1 UI: http://127.0.0.1:{args.port} (loopback only; Ctrl+C to stop)")
    if not args.no_browser: threading.Timer(0.7, lambda: webbrowser.open(f"http://127.0.0.1:{args.port}")).start()
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()


if __name__ == "__main__": main()
