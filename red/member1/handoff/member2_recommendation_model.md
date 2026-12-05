# Handoff -> Red Team Member 2 (scenario identification and future recommendation)

**Recommended dataset:** `data/processed/session_main/run_summaries.csv` joined to `data/ground_truth/session_main/run_labels.csv`.
**Dataset version:** `1.0.0+session_main`; 60 independent executions, 4436 labeled events, quality gate passed.
**Small replay dataset:** `data/samples/processed/session_sample/`; 12 runs and 887 events, explicitly not a training dataset.

| Need | File |
|---|---|
| Event-level observations (features only) | `data/processed/session_main/model_observations.csv` (key `event_id`) |
| Run-level observation aggregates (recommended unit, 60 rows) | `data/processed/session_main/run_summaries.csv` (key `run_id`) |
| Feature dictionary | `docs/data_dictionary.md`, `schemas/data_dictionary_v1.0.0.csv` |
| Scenario catalogue (approved scenarios + variants) | `handoff/scenario_catalogue.json` |
| Scenario -> observation mapping | `data/ground_truth/session_main/event_labels.csv` (event_id -> run_id, scenario_id, scenario_reference, variant, label) and `run_labels.csv` |
| Live demo / replay | [Repository README](../../../README.md) sections "Demo - operator-approved live run, logs, and Member 2 handoff" and "Option A - Replay the supplied sample" |
| Automated quality report | `data/processed/session_main/quality_report.json` |

**Labels are target-only.** Join labels to features by `event_id` / `run_id` inside your training script; never pass `label`, `scenario_id`,
`variant`, `scenario_reference` or `run_id` as features. `python -m pytest tests/test_ground_truth_and_scenarios.py` checks the delivered files.

**Practical guidance (facts, not model advice you must follow)**
* Run-level classes are balanced (20/20/20); event-level classes are not (recon 2.7k+ events vs benign 335). Split **by run_id** (or by variant for an unseen-variant test); event-level random splits leak neighbouring events of one run.
* Run summaries are computed over events grouped by run; in a real deployment run boundaries would be unknown, so treat them as a lab convenience.
* 12 variants x 5 repetitions: only 5 runs per variant. Expect high accuracy; that reflects the simulator's regularity, not real-world difficulty.
* A recommender must output only scenarios present in `scenario_catalogue.json` (pre-approved); execution still requires `--approved-by`.

## Dataset inventory

| File | Rows | Contents |
|---|---:|---|
| `data/processed/session_main/run_summaries.csv` | 60 | Primary model-features per execution: run_id plus 11 observed aggregates |
| `data/ground_truth/session_main/run_labels.csv` | 60 | Target-only run_id, scenario_id, variant and label |
| `data/processed/session_main/model_observations.csv` | 4436 unique events | Event-level features with event_id join key |
| `data/ground_truth/session_main/event_labels.csv` | 4436 | Target-only event_id, run_id, scenario_id, variant and label |
| `data/processed/session_main/events.csv` | 4436 | Full observed evidence; join by event_id, never use ground-truth fields |
| `data/processed/session_main/quality_report.json` | 1 report | Counts, missing values, duplicates, completeness, leakage and baseline metrics |

## Run-level feature dictionary

| Feature | Type | Unit | Definition |
|---|---|---|---|
| `n_flows` | integer | flows/run | Non-duplicate tcp_flow events labeled to the run |
| `n_distinct_dst_ports` | integer | ports/run | Distinct destination ports in observed flows |
| `n_rejected_flows` | integer | flows/run | Flows classified as rejected |
| `rejected_ratio` | float/null | 0-1 | Rejected flows divided by total flows |
| `mean_flow_duration_s` | float/null | seconds | Mean observed flow duration |
| `total_payload_bytes` | integer | bytes/run | Sum of observed TCP payload byte counts |
| `n_auth_attempts` | integer | attempts/run | Authentication application events |
| `n_auth_failures` | integer | failures/run | Auth events with failure result |
| `n_auth_successes` | integer | successes/run | Auth events with success result |
| `n_http_errors` | integer | responses/run | HTTP status >= 400 |
| `observed_span_s` | float/null | seconds | Time from first to last observed event |
| `flows_per_second` | float/null | flows/second | Flow count divided by observed span |

These aggregates use telemetry only. `run_id` is a grouping key, not a feature.

## Targets

Use `label` with values `benign`, `reconnaissance`, or `failed_authentication` for scenario identification.
The current files do **not** contain an objective, current context or independent optimum-next-action target. They therefore do not support genuine attack-scenario recommendation. A recommendation target must be collected separately under a documented approval policy and must be allowed to contain only approved catalogue scenarios.

## Reproducible training example

```python
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

Xy = pd.read_csv("data/processed/session_main/run_summaries.csv").merge(
    pd.read_csv("data/ground_truth/session_main/run_labels.csv"),
    on="run_id", validate="one_to_one")

y = Xy["label"]
groups = Xy["run_id"]
X = Xy.drop(columns=[
    "run_id", "label", "scenario_id", "variant"
])

splitter = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=1337)
train, test = next(splitter.split(X, y, groups))
X_train, X_test = X.iloc[train], X.iloc[test]
y_train, y_test = y.iloc[train], y.iloc[test]
```

Fit imputers and encoders on `X_train` only. The numeric run-summary matrix is already numeric and should use median imputation and scaling inside each training fold.

## Validation and limitations

The main dataset passes completeness, label coverage and leakage gates. Event-level random splits are invalid. The 60 runs are synthetic, balanced and highly regular; only 5 repetitions exist per variant. The baseline run-level logistic-regression diagnostic measured precision, recall and F1 of 1.0 with 0 confusion, but this is laboratory performance, not real-world generalization.
