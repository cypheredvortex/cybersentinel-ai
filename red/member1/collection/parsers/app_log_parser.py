"""Parse the target application JSONL log; malformed lines are returned, not raised."""
import json

REQUIRED = ("ts", "event", "service", "peer_addr", "peer_port", "local_port")
EVENTS = {"auth_attempt", "http_request"}


def read_app_log(path):
    recs, bad = [], []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            line = line.rstrip("\n")
            if not line.strip():
                continue
            try:
                r = json.loads(line)
                if not isinstance(r, dict):
                    raise ValueError("not a JSON object")
                miss = [k for k in REQUIRED if k not in r]
                if miss:
                    raise ValueError(f"missing keys {miss}")
                if r["event"] not in EVENTS:
                    raise ValueError(f"unknown event {r['event']!r}")
                recs.append(r)
            except ValueError as exc:  # JSONDecodeError is a ValueError
                bad.append({"source": "target_app_log", "line": n, "reason": str(exc), "raw": line[:300]})
    return recs, bad
