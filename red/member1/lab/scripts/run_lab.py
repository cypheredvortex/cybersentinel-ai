"""Lab orchestrator: isolation check -> start target + capture -> run approved scenarios -> stop.

Scenarios NEVER run without --approved-by. Use --dry-run to print the plan only.
"""
import argparse, hashlib, importlib, json, pathlib, random, socket, sys, datetime as dt

from lab.scripts.labconfig import load_config, MEMBER1
from lab.scripts import isolation
from lab.scripts.target_service import TargetLab, now_iso
from lab.scripts.sniffer import Sniffer
from scenarios.common import ScenarioContext

MODULES = {"S0_BENIGN": "scenarios.benign_activity.scenario",
           "S1_RECON": "scenarios.reconnaissance.scenario",
           "S2_FAILED_AUTH": "scenarios.failed_connections.scenario"}


def build_plan(seed, reps, scenario=None, ordered_scenarios=False):
    rng = random.Random(seed)
    plan = []
    for sid, mod in MODULES.items():
        if scenario and sid != scenario:
            continue
        m = importlib.import_module(mod)
        for variant in m.VARIANTS:
            for r in range(reps):
                plan.append({"scenario_id": sid, "variant": variant, "label": m.LABEL, "rep": r})
    if not ordered_scenarios:
        rng.shuffle(plan)  # default: run order must not leak the scenario
    for i, p in enumerate(plan):
        p["run_id"] = f"run_{i:04d}"
        p["seed"] = rng.randrange(2**31)
    return plan


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def eth_tx_bytes():
    try:
        with open("/proc/net/dev") as fh:
            return {l.split(":")[0].strip(): int(l.split(":")[1].split()[8]) for l in fh.readlines()[2:]}
    except (FileNotFoundError, PermissionError, OSError):
        return {}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--session", default=None, help="session id (default: timestamp)")
    ap.add_argument("--seed", type=int, default=1337)
    ap.add_argument("--reps", type=int, default=5, help="repetitions per variant")
    ap.add_argument("--sleep-scale", type=float, default=1.0,
                    help="scale modeled scenario delays from 0 (none) to 1 (original timing)")
    ap.add_argument("--ordered-scenarios", action="store_true",
                    help="run catalogue scenarios in order, grouping each scenario's variants")
    ap.add_argument("--scenario", choices=sorted(MODULES), default=None,
                    help="optional single approved scenario category; default runs all categories")
    ap.add_argument("--raw-root", default=str(MEMBER1 / "data" / "raw"))
    ap.add_argument("--truth-root", default=str(MEMBER1 / "data" / "ground_truth"))
    ap.add_argument("--approved-by", default=None, help="name of the human approving this execution")
    ap.add_argument("--capture-mode", choices=("pcap", "log-only"), default="pcap",
                    help="pcap requires AF_PACKET; log-only records fresh simulator application events")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    if not 0 <= a.sleep_scale <= 1:
        ap.error("--sleep-scale must be between 0 and 1")
    cfg = load_config()
    plan = build_plan(a.seed, a.reps, a.scenario, ordered_scenarios=a.ordered_scenarios)
    print(f"Plan: {len(plan)} runs ({a.reps} reps x variants), seed={a.seed}, "
          f"sleep scale={a.sleep_scale:g}, target={cfg['target_address']} only")
    if a.dry_run:
        for p in plan[:8]:
            print("  ", p["run_id"], p["scenario_id"], p["variant"])
        print("   ... dry-run only, nothing executed")
        return 0
    if not a.approved_by:
        print("REFUSED: scenarios require explicit human approval (--approved-by NAME).", file=sys.stderr)
        return 2
    capture_mode = a.capture_mode
    if capture_mode == "pcap" and (not sys.platform.startswith("linux") or not hasattr(socket, "AF_PACKET")):
        print("REFUSED: pcap capture mode requires Linux AF_PACKET; explicitly choose --capture-mode log-only for local simulator logs.", file=sys.stderr)
        return 3
    pre = isolation.check(cfg, capture_required=capture_mode == "pcap")
    if not pre["all_passed"]:
        print(json.dumps(pre, indent=2), file=sys.stderr)
        print("Isolation pre-check FAILED: network scenarios not executed. Use replay of data/samples.", file=sys.stderr)
        return 3
    session = a.session or dt.datetime.now(dt.timezone.utc).strftime("session_%Y%m%dT%H%M%SZ")
    raw, truth = pathlib.Path(a.raw_root) / session, pathlib.Path(a.truth_root) / session
    raw.mkdir(parents=True, exist_ok=False)
    truth.mkdir(parents=True, exist_ok=False)
    target = TargetLab(cfg, raw / "target_app.log.jsonl")
    target.start()
    post = isolation.check(cfg, target_running=True, capture_required=capture_mode == "pcap")
    (raw / "isolation_report.json").write_text(json.dumps(post, indent=2))
    if not post["all_passed"]:
        target.stop()
        print("Isolation check with target running FAILED; aborting.", file=sys.stderr)
        return 3
    sniff = None
    if capture_mode == "pcap":
        sniff = Sniffer(cfg["capture_interface"], cfg["authorized_port_range"], raw / "capture.pcap")
        try:
            sniff.start()
        except RuntimeError:
            target.stop()
            raise
    runs = []
    try:
        tx0, started = eth_tx_bytes(), now_iso()
        for progress, p in enumerate(plan, 1):
            print(f"RUN_STARTED {progress}/{len(plan)} {p['scenario_id']}/{p['variant']}", flush=True)
            mod = importlib.import_module(MODULES[p["scenario_id"]])
            ctx = ScenarioContext(cfg, p["seed"], sleep_scale=a.sleep_scale)
            t0 = now_iso()
            info = mod.run(p["variant"], ctx)
            t1 = now_iso()
            runs.append({**p, "start_utc": t0, "end_utc": t1, "client_ports": ctx.client_ports,
                         "connection_attempts": ctx.attempts, "info": info or {}})
            print(f"RUN_PROGRESS {progress}/{len(plan)} {p['scenario_id']}/{p['variant']}", flush=True)
    finally:
        try:
            if sniff:
                sniff.stop()
        finally:
            target.stop()
    tx1 = eth_tx_bytes()
    with open(truth / "runs.jsonl", "w") as fh:
        for r in runs:
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    meta = {"session_id": session, "lab_version": cfg["lab_version"], "seed": a.seed, "reps": a.reps,
            "sleep_scale": a.sleep_scale,
            "approved_by": a.approved_by, "started_utc": started, "ended_utc": now_iso(),
            "capture_mode": capture_mode,
            "packets_captured": sniff.packets if sniff else None,
            "kernel_packets_seen": sniff.kernel_packets if sniff else None,
            "kernel_packet_drops": sniff.kernel_drops if sniff else None,
            "expected_flows_from_client_attempts": sum(r["connection_attempts"] for r in runs), "runs": len(runs),
            "capture_method": ("python AF_PACKET on lo, outgoing frames only, headers truncated to 80 bytes"
                               if sniff else "log-only: fresh local simulator application JSONL; packet capture unavailable"),
            "informational_eth0_tx_delta_bytes": tx1.get("eth0", 0) - tx0.get("eth0", 0),
            "informational_note": "eth0 delta includes unrelated sandbox traffic; it is not a pass/fail isolation test",
            "files": {n: sha256(raw / n) for n in ((["capture.pcap"] if sniff else []) + ["target_app.log.jsonl"] )}}
    (raw / "session_meta.json").write_text(json.dumps(meta, indent=2))
    print(json.dumps(meta, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
