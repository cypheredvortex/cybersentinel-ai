"""Manual lab control: start (foreground target, Ctrl-C to stop) | status | reset.
Normal data generation does not need this: run_lab.py starts and stops the target itself."""
import argparse, pathlib, shutil, signal, sys, threading
from lab.scripts.labconfig import load_config, MEMBER1
from lab.scripts import isolation
from lab.scripts.target_service import TargetLab


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("cmd", choices=["start", "status", "reset"])
    ap.add_argument("--yes", action="store_true", help="confirm reset")
    a = ap.parse_args(argv)
    cfg = load_config()
    if a.cmd == "status":
        binds = isolation._listening_binds()
        for n, s in cfg["services"].items():
            print(f"{n:9s} port {s['port']}: {'LISTENING on ' + binds[s['port']] if s['port'] in binds else 'stopped'}")
        return 0
    if a.cmd == "start":
        rep = isolation.check(cfg)
        if not rep["all_passed"]:
            print("Isolation pre-check failed; not starting.", file=sys.stderr)
            return 3
        log = MEMBER1 / "data" / "raw" / "manual_target.log.jsonl"
        log.parent.mkdir(parents=True, exist_ok=True)
        lab = TargetLab(cfg, log)
        lab.start()
        print(f"Target up on {cfg['target_address']} (loopback only). Log: {log}. Ctrl-C to stop.")
        try:
            signal.pause()
        except KeyboardInterrupt:
            pass
        lab.stop()
        print("stopped")
        return 0
    # reset: delete generated data, keep committed samples and schemas
    if not a.yes:
        print("Refusing to delete generated data without --yes", file=sys.stderr)
        return 2
    for sub in ("raw", "processed", "ground_truth"):
        for p in (MEMBER1 / "data" / sub).glob("*"):
            if p.name != ".gitkeep":
                shutil.rmtree(p) if p.is_dir() else p.unlink()
    print("Generated data removed (data/samples kept). Lab services are stateless: nothing else to reset.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
