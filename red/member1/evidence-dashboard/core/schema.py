"""
CyberSentinel AI - Common schema (versioned)
=============================================
Single source of truth for the shape of a log event and of the feature
vector derived from it. Every scenario generator writes events in this
shape; the feature extractor and the model both read it. Bump
SCHEMA_VERSION whenever a field is added/removed/renamed so old exports
stay traceable.
"""

from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from typing import Optional
import uuid

SCHEMA_VERSION = "1.0.0"

# The set of scenarios this lab is authorized to run. Keep this list in
# sync with the project's approved-scenarios agreement.
SCENARIOS = ["baseline", "recon", "auth_failure"]

# NOTE: this module intentionally stops at the event/feature schema.
# Choosing a label vocabulary for "what the model should recommend" is
# Member 2's modeling decision, made once they design the recommender -
# Member 1's handoff contract is the schema below plus the ground-truth
# `scenario` field already on every LogEvent/row of the exported dataset.


@dataclass
class LogEvent:
    """One atomic, ground-truth-labeled event produced by a scenario run."""
    event_id: str
    run_id: str
    timestamp: str                 # ISO-8601 UTC
    scenario: str                  # one of SCENARIOS
    source_ip: str
    dest_ip: str
    dest_port: int
    protocol: str                  # "tcp" | "udp"
    event_type: str                # e.g. "port_probe", "login_attempt", "handshake"
    status: str                    # "success" | "failed" | "timeout"
    payload_size: int
    duration_ms: float
    label: Optional[str] = None    # ground truth, kept separate from model-facing features
    schema_version: str = SCHEMA_VERSION

    @staticmethod
    def new(run_id: str, scenario: str, **kwargs) -> "LogEvent":
        return LogEvent(
            event_id=str(uuid.uuid4()),
            run_id=run_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            scenario=scenario,
            **kwargs,
        )

    def to_dict(self):
        return asdict(self)


@dataclass
class FeatureVector:
    """
    Aggregated, run-level features computed from a window of LogEvents.
    This is what Member 2's model will actually train/score on - never
    raw ground-truth labels, so it only ever sees what a real monitoring
    pipeline would see.
    """
    run_id: str
    window_start: str
    window_end: str
    n_events: int
    events_per_minute: float
    unique_dest_ports: int
    unique_dest_ips: int
    failed_ratio: float
    timeout_ratio: float
    avg_payload_size: float
    avg_duration_ms: float
    protocol_diversity: int
    inter_event_std_ms: float
    off_hours_ratio: float
    schema_version: str = SCHEMA_VERSION

    FEATURE_ORDER = [
        "events_per_minute", "unique_dest_ports", "unique_dest_ips",
        "failed_ratio", "timeout_ratio", "avg_payload_size",
        "avg_duration_ms", "protocol_diversity", "inter_event_std_ms",
        "off_hours_ratio",
    ]

    def to_vector(self):
        d = asdict(self)
        return [d[k] for k in self.FEATURE_ORDER]

    def to_dict(self):
        return asdict(self)
