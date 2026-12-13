"""
CyberSentinel AI - Feature extractor
=====================================
Turns a list of raw LogEvent dicts (one run's worth, or a trailing
window of one) into a single FeatureVector. Deliberately never reads
the 'label' field - this mirrors a real monitoring pipeline, which
only ever sees traffic, not ground truth.
"""

from datetime import datetime
from statistics import pstdev, mean

from core.schema import FeatureVector


def _parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts)


def extract(events: list, run_id: str = None) -> FeatureVector:
    if not events:
        return FeatureVector(
            run_id=run_id or "empty", window_start="", window_end="",
            n_events=0, events_per_minute=0.0, unique_dest_ports=0,
            unique_dest_ips=0, failed_ratio=0.0, timeout_ratio=0.0,
            avg_payload_size=0.0, avg_duration_ms=0.0, protocol_diversity=0,
            inter_event_std_ms=0.0, off_hours_ratio=0.0,
        )

    events = sorted(events, key=lambda e: e["timestamp"])
    times = [_parse_ts(e["timestamp"]) for e in events]
    span_s = max((times[-1] - times[0]).total_seconds(), 0.001)
    n = len(events)

    failed = sum(1 for e in events if e["status"] in ("failed", "timeout"))
    timeouts = sum(1 for e in events if e["status"] == "timeout")

    inter_event_ms = [
        (times[i] - times[i - 1]).total_seconds() * 1000
        for i in range(1, len(times))
    ] or [0.0]

    off_hours = sum(1 for t in times if t.hour < 6 or t.hour >= 22)

    fv = FeatureVector(
        run_id=run_id or events[0]["run_id"],
        window_start=events[0]["timestamp"],
        window_end=events[-1]["timestamp"],
        n_events=n,
        events_per_minute=round(n / (span_s / 60), 3) if span_s > 0 else float(n),
        unique_dest_ports=len({e["dest_port"] for e in events}),
        unique_dest_ips=len({e["dest_ip"] for e in events}),
        failed_ratio=round(failed / n, 4),
        timeout_ratio=round(timeouts / n, 4),
        avg_payload_size=round(mean(e["payload_size"] for e in events), 3),
        avg_duration_ms=round(mean(e["duration_ms"] for e in events), 3),
        protocol_diversity=len({e["protocol"] for e in events}),
        inter_event_std_ms=round(pstdev(inter_event_ms), 3) if len(inter_event_ms) > 1 else 0.0,
        off_hours_ratio=round(off_hours / n, 4),
    )
    return fv
