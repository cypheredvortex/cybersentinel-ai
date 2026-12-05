"""Generate data dictionary, scenario specifications (with MEASURED observations), dataset statistics
and the scenario catalogue from the actual processed dataset.

Usage: python docs/build_docs.py [session] [--processed-root PATH] [--truth-root PATH]
"""
import argparse, importlib, json, pathlib, sys
import pandas as pd

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("session", nargs="?", default="session_main")
ap.add_argument("--processed-root", default=None)
ap.add_argument("--truth-root", default=None)
a = ap.parse_args()
SESSION = a.session
default_proc = ROOT / "data" / "processed"
default_truth = ROOT / "data" / "ground_truth"
sample_proc = ROOT / "data" / "samples" / "processed"
sample_truth = ROOT / "data" / "samples" / "ground_truth"

if a.processed_root is None:
    processed_root = sample_proc if (default_proc / SESSION).exists() is False and (sample_proc / SESSION).exists() else default_proc
else:
    processed_root = pathlib.Path(a.processed_root)
if not processed_root.is_absolute():
    processed_root = ROOT / processed_root

if a.truth_root is None:
    truth_root = sample_truth if processed_root == sample_proc else default_truth
else:
    truth_root = pathlib.Path(a.truth_root)
if not truth_root.is_absolute():
    truth_root = ROOT / truth_root

proc, truth = processed_root / SESSION, truth_root / SESSION
for required in (proc / "dataset_card.json", proc / "events.csv", proc / "run_summaries.csv",
                 truth / "event_labels.csv", truth / "run_labels.csv", truth / "runs.jsonl"):
    if not required.exists():
        raise FileNotFoundError(
            f"Missing required dataset file: {required}. "
            "Run the normalization pipeline for this session, or replay the sample with "
            "'python -m collection.normalization.pipeline session_sample "
            "--raw-root data/samples/raw --truth-root data/samples/ground_truth "
            "--out-root data/samples/processed'."
        )
schema = json.loads((ROOT / "schemas/event_schema_v1.0.0.json").read_text())
card = json.loads((proc / "dataset_card.json").read_text())
ev, lab = pd.read_csv(proc / "events.csv"), pd.read_csv(truth / "event_labels.csv")
rs, rl = pd.read_csv(proc / "run_summaries.csv"), pd.read_csv(truth / "run_labels.csv")
runs = [json.loads(l) for l in (truth / "runs.jsonl").read_text().splitlines()]
m = ev.merge(lab, on="event_id")

# ---- data dictionary
rows = []
for k, v in schema["properties"].items():
    t = v["type"] if isinstance(v["type"], str) else "/".join(v["type"])
    rows.append({"field": k, "type": t, "unit": v["x-unit"], "description": v["x-description"], "mandatory": v["x-mandatory"],
                 "missing_value_policy": v["x-missing_policy"], "validation": v["x-validation"], "justification": v["x-justification"],
                 "model_feature": v["x-model_feature"]})
dd = pd.DataFrame(rows)
dd.to_csv(ROOT / "schemas/data_dictionary_v1.0.0.csv", index=False)
md = ["# Data dictionary - event schema v1.0.0\n",
      "One row per observed event (`events.csv` / `events.json`). `model_feature = True` columns are the ONLY columns in `model_observations.*`.",
      "`scenario_reference`, `label`, `scenario_id`, `variant`, `run_id` are ground truth: they exist only under `data/ground_truth/` "
      "(schema `ground_truth_schema_v1.0.0.json`) and are joined by `event_id`. The brief's suggested `scenario_reference` field was deliberately "
      "moved there to prevent leakage.\n",
      "CSV missing values = empty cell; JSON missing values = `null`.\n",
      "| Field | Type | Unit | Mandatory | Model feature | Description | Missing-value policy | Validation | Justification |", "|---|---|---|---|---|---|---|---|---|"]
for r in rows:
    md.append(f"| `{r['field']}` | {r['type']} | {r['unit']} | {'yes' if r['mandatory'] else 'conditional'} | {'yes' if r['model_feature'] else 'no'} | {r['description']} | {r['missing_value_policy']} | {r['validation']} | {r['justification']} |")
md += ["\n## Fields from the brief that are NOT provided\n",
       "None of the 15 suggested fields is invented. `scenario_reference` is ground truth (see above). All others exist. Fields that are inherently "
       "unavailable at application level (`packet_count`, `byte_count`, `duration`, `connection_state`) are null for application events rather than estimated.\n",
       "## Fields commonly present in other datasets but NOT observable here\n",
       "TCP flag counts, TTL, window sizes, inter-arrival statistics, bidirectional byte split, payload content, MAC addresses, TLS metadata, "
       "geo/ASN information, process/host identity. See `handoff/blue_team.md` for compatibility gaps."]
(ROOT / "docs/data_dictionary.md").write_text("\n".join(md) + "\n")

# ---- scenario specs
SPEC = {
 "S0_BENIGN": dict(name="Benign baseline activity", module="scenarios.benign_activity.scenario",
   objective="Provide ordinary, successful local client activity (plus realistic benign noise: a typo'd login, a 404) as the comparison class.",
   hypothesis="Benign sessions show established, normally closed flows, HTTP 200 responses and successful authentications; no rejected-port bursts and no sustained auth failures.",
   expected="Mostly `established_closed` flows to the 4 service ports; `auth_result=success` events; `http_status=200`; at most one auth failure per run; zero `rejected` flows.",
   limits="Client behaviour is scripted and far more regular than human or enterprise traffic; only 4 variants."),
 "S1_RECON": dict(name="Controlled network reconnaissance (TCP connect scan)", module="scenarios.reconnaissance.scenario",
   objective="Generate observable reconnaissance against the single loopback target using bounded connect-only probing.",
   hypothesis="Reconnaissance produces many short flows to many distinct destination ports, dominated by `rejected` outcomes, with few or no application events.",
   expected="High `n_flows` and `n_distinct_dst_ports`, `rejected_ratio` near 1 for sweeps; banner reads for `service_probe`; zero auth events.",
   limits="Connect scan only (no SYN/stealth scan, no service fingerprinting beyond banner read); scan target is a simulator with 4 open ports; sweep sizes capped (<=320 ports/run, budget 600 connections)."),
 "S2_FAILED_AUTH": dict(name="Simulated failed connections and authentication attempts", module="scenarios.failed_connections.scenario",
   objective="Generate bounded failed authentication and dropped-connection events against local simulated services using synthetic identities and dummy passwords.",
   hypothesis="Failed-auth runs show repeated `auth_result=failure` events (HTTP 401 on http_sim) against few destination ports, with established flows and no rejected-port bursts.",
   expected="Many auth failures on ssh_sim/http_sim, `http_status=401` for http_sim logins, no successful logins; `connect_and_drop` shows short established flows with almost no payload and no application event.",
   limits="Simulated services, no lockout/rate-limiting behaviour, attempts bounded (<=24 per run); passwords never logged; not a model of real credential-stuffing infrastructure."),
}
cat = {"catalogue_version": "1.0.0", "approval_required": True, "scenarios": []}
for sid, s in SPEC.items():
    mod = importlib.import_module(s["module"])
    sr = [r for r in runs if r["scenario_id"] == sid]
    out = [f"# {sid} - {s['name']}\n", f"**Scenario ID:** `{sid}`  \n**Label (ground truth):** `{mod.LABEL}`  \n**Dataset:** `{SESSION}` (schema v1.0.0)\n",
           f"## Objective\n{s['objective']}\n", f"## Hypothesis\n{s['hypothesis']}\n",
           "## Environment\nLoopback-only single-host lab (`lab/architecture/architecture.md`): simulated services on 127.0.0.1:{12080,12222,12121,13306}; capture = Python AF_PACKET on `lo` + target application log.\n",
           "## Authorized scope\nTarget 127.0.0.1 only; ports 11000-13999; <=600 connections per run; synthetic identities only. Enforced in code by `assert_authorized`; violations raise `ScopeViolation`.\n",
           "## Preconditions\n1. `python -m lab.scripts.isolation` passes. 2. Explicit human approval given via `--approved-by`. 3. No other process uses ports 11000-13999.\n",
           "## Execution procedure\n`python -m lab.scripts.run_lab --session <id> --approved-by \"NAME\"` runs every variant (shuffled with seed, default 5 repetitions) with 0.3 s between runs. Variants:\n"]
    out += [f"- `{k}`: {v}" for k, v in mod.VARIANTS.items()]
    out += ["", f"## Expected observations\n{s['expected']}\n", "## Actual observations (measured, `" + SESSION + "`)\n",
            "| Variant | Runs | Mean flows/run | Mean distinct dst ports | Mean rejected ratio | Mean auth failures | Mean auth successes | Mean observed span (s) |", "|---|---|---|---|---|---|---|---|"]
    for v in mod.VARIANTS:
        ids = rl[(rl.scenario_id == sid) & (rl.variant == v)].run_id
        d = rs[rs.run_id.isin(ids)]
        rr = d.rejected_ratio.mean()
        out.append(f"| `{v}` | {len(ids)} | {d.n_flows.mean():.1f} | {d.n_distinct_dst_ports.mean():.1f} | {'n/a' if pd.isna(rr) else f'{rr:.3f}'} | {d.n_auth_failures.mean():.1f} | {d.n_auth_successes.mean():.1f} | {d.observed_span_s.mean():.2f} |")
    sub = m[m.scenario_id == sid]
    out += [f"\nTotals: {len(sub)} events ({sub.event_type.value_counts().to_dict()}); flow states {sub.connection_state.value_counts().to_dict()}; auth results {sub.auth_result.value_counts().to_dict()}.\n",
            f"## Limitations\n{s['limits']} Ephemeral source ports and sub-millisecond timing differ between replays; counts per run are reproducible (verified by `test_scenarios_are_reproducible_across_independent_sessions`).\n",
            "## Reproduction instructions\n```\ncd red/member1\npip install -r requirements.txt\npython -m lab.scripts.isolation\npython -m lab.scripts.run_lab --session my_session --seed 1337 --approved-by \"YOUR NAME\"\npython -m collection.normalization.pipeline my_session\npython -m pytest -q\n```\nWithout capture privileges, replay `data/samples/raw/session_sample` with the pipeline command.\n"]
    (ROOT / f"docs/scenarios/{sid}.md").write_text("\n".join(out))
    cat["scenarios"].append({"scenario_id": sid, "name": s["name"], "label": mod.LABEL, "status": "approved-in-lab-only",
                             "variants": [{"variant": k, "scenario_reference": f"{sid}/{k}", "description": v} for k, v in mod.VARIANTS.items()]})
(ROOT / "handoff/scenario_catalogue.json").write_text(json.dumps(cat, indent=2))

# ---- dataset statistics
st = ["# Dataset statistics - " + card["dataset_version"], "", f"Generated: {card['generation_date_utc']}  ", f"Collection method: {card['collection_method']}  ",
      f"Scenario source: {card['scenario_source']}", "",
      f"* Events: **{card['events_total']}** ({card['events_by_type']}); duplicates flagged: {card['duplicates_flagged']}; quarantined: {card['quarantined_records']}",
      f"* Capture completeness: {card['capture_completeness']}",
      f"* Event-level class distribution: {card['class_distribution_events']}",
      f"* Run-level class distribution: {card['class_distribution_runs']} ({card['run_summaries_rows']} runs)",
      f"* Feature list (model input): {card['feature_list']}", "", "## Missing values per field (structural nulls, see policy)", "", "| Field | Nulls |", "|---|---|"]
st += [f"| {k} | {v} |" for k, v in card["missing_values_per_field"].items()]
st += ["", "## Class imbalance warning", "Event-level classes are imbalanced because reconnaissance emits one event per probed port (a sweep = ~300 events) whereas benign runs emit ~10-30. "
       "Run-level (`run_summaries.csv`) is balanced 20/20/20 and is the recommended unit for scenario-recommendation training. Evaluate by run, not by event, to avoid optimistic splits.",
       "", "## Known limitations"] + [f"* {x}" for x in card["known_limitations"]]
(ROOT / "docs/dataset_statistics.md").write_text("\n".join(st) + "\n")
print("docs generated for", SESSION)
