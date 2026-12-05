"""Ground-truth leakage guard: observations offered to models must not carry labels or scenario identity."""
import json, re
import pandas as pd

GROUND_TRUTH_COLUMNS = {"label", "scenario_id", "scenario_reference", "variant", "run_id", "approved_by"}
SCENARIO_TOKENS = re.compile(r"S[012]_|recon|failed_auth|benign|sweep|spray|narrow|wide_random|service_probe|single_account|connect_and_drop|health_check|web_browsing|valid_login|mixed_routine|slow_failed", re.I)


def find_leaks(model_observations: pd.DataFrame, schema: dict):
    """Return a list of human-readable leakage findings (empty list = clean)."""
    findings = []
    expected = ["event_id"] + [k for k, v in schema["properties"].items() if v.get("x-model_feature")]
    if list(model_observations.columns) != expected:
        findings.append(f"columns {list(model_observations.columns)} differ from schema model features {expected}")
    for c in model_observations.columns:
        if c in GROUND_TRUTH_COLUMNS:
            findings.append(f"ground-truth column present: {c}")
        if c in schema["properties"] and c not in expected:
            findings.append(f"non-feature schema field in model input: {c}")
        if not pd.api.types.is_numeric_dtype(model_observations[c]) and not pd.api.types.is_bool_dtype(model_observations[c]):
            for v in model_observations[c].dropna().astype(str).unique():
                if SCENARIO_TOKENS.search(v):
                    findings.append(f"scenario-revealing value in {c}: {v!r}")
                    break
    for k in schema["properties"]:
        if SCENARIO_TOKENS.search(k):
            findings.append(f"scenario-revealing field name in schema: {k}")
    return findings
