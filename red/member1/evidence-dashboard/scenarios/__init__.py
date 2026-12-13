"""Scenario registry - maps scenario name -> runnable module."""
from scenarios import baseline_traffic, recon_scenario, auth_failure_scenario

REGISTRY = {
    "baseline": {
        "label": "Benign Baseline Traffic",
        "description": "Reference traffic with no attack pattern.",
        "module": baseline_traffic,
        "default_n_events": 12,
    },
    "recon": {
        "label": "Controlled Local Reconnaissance",
        "description": "Fast sequential port-probe sweep over loopback dummy services.",
        "module": recon_scenario,
        "default_n_events": 20,
    },
    "auth_failure": {
        "label": "Simulated Auth Failures",
        "description": "Repeated login attempts against a disposable local login service.",
        "module": auth_failure_scenario,
        "default_n_events": 15,
    },
}
