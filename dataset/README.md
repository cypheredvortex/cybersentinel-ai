# dataset/ - reconnaissance -> scenario recommendation (v1.0.0)

Training data for **Red Team Member 2's recommendation model**. Each row describes ONE simulated host as seen by a
reconnaissance tool (nmap 7.94SVN plus lightweight service probes); the target is the **approved lab scenario** that
actually produced the most observable failed-authentication evidence on that host when it was executed.

*All hosts are simulators on loopback addresses (127.0.10.N). Nothing outside the lab was contacted. The dataset is
synthetic and must not be presented as real enterprise reconnaissance data.*

## Contents
| Path | What it is |
|---|---|
| `features/recon_features.csv` / `.json` | One row per host: reconnaissance-derived observations (model INPUT). Key `host_id`. |
| `targets/recommendation_targets.csv` / `.json` | Labels (model TARGET), kept apart from features: `target_scenario` (primary, 7 classes), `target_variant`, `target_service`, `target_best_score`. |
| `targets/candidate_scores.csv` | Every candidate scenario executed per host with measured failures / wasted attempts / score (for ranking or regression targets and for oracle comparisons). **Not model input.** |
| `splits/train.csv`, `validation.csv`, `test.csv` | Ready-to-use stratified split (train 107 / test 24 / validation 23). Columns: `host_id`, the 17 features, and the single label `target_scenario` (secondary targets are deliberately NOT included so they cannot leak). `splits/splits.csv` is the host -> split map. |
| `example_training.py`, `requirements.txt` | Runnable example (one-hot encoding, imputation, tree + forest, comparison with a hand-written rule). `python example_training.py` works from inside this folder. |
| `schema/` | JSON Schema, `data_dictionary.csv` (type, unit, mandatory, missing-value policy, model-feature flag), `feature_list.json`. |
| `raw_recon/host_XXXX/` | Original evidence per host: `nmap.xml` (real tool output), `probes.json`, `target_app.log.jsonl`, `evaluation.json`. |
| `ground_truth/host_profiles.json` | The simulator's hidden configuration per host (rate limits, login page, delay). Used only to validate the labels. **Never a feature.** |
| `quality_report.json`, `dataset_card.json`, `MANIFEST.sha256`, `quarantine.jsonl` | Automated quality gate, statistics, file hashes, rejected records. |

## How the data was produced
1. **Hosts.** 154 simulated hosts (seeded sampler, class-balanced, ids assigned after shuffling) each expose a random subset of
   ssh_sim / http_sim / ftp_sim / db_sim with host-specific product banners, optional per-service rate limiting (4 or 6 connections/s),
   an HTTP login page that may be disabled, and a response delay.
2. **Reconnaissance.** `nmap -sT -sV` over 40 ports (raw XML kept), then probes: banner/product classification, `GET /login`,
   and a 12-connection burst per login-capable service that reveals rate limiting (`burst_answered_ratio_*`).
3. **Labelling by execution.** The approved scenario variants `single_account_repeat` (15 attempts), `multi_account_spray` (24),
   `slow_failed` (8) are really run against every service they apply to, with synthetic identities and dummy passwords.
   `score = failures_observed - 0.5 * wasted_attempts`, counted from the target's own log. The best candidate is the label if its score
   is > 0, otherwise `no_scenario_recommended`. Ties are broken by this priority: multi_account_spray@http_sim, single_account_repeat@ssh_sim, single_account_repeat@ftp_sim, slow_failed@ssh_sim, slow_failed@http_sim, slow_failed@ftp_sim.
4. **Checks.** The measured best scenario equals the analytic expectation for every host; see `quality_report.json`.

## Use it
```bash
pip install -r requirements.txt          # pandas + scikit-learn
python example_training.py               # trains, evaluates on validation + test, compares with the rule baseline
```
```python
import json, pandas as pd
fl = json.load(open("schema/feature_list.json"))
train = pd.read_csv("splits/train.csv"); test = pd.read_csv("splits/test.csv")
X_train, y_train = train[fl["features"]], train["target_scenario"]
# categorical: fl["categorical"] (one-hot); booleans: fl["boolean"]; empty cells = structural missing values (impute; policy in schema/data_dictionary.csv)
```
Hosts are independent, so evaluating on `test.csv` is valid. Keep `test.csv` for the final number only. Use `targets/candidate_scores.csv` for
"regret" analysis (score of the recommended scenario versus the best one) or for ranking/regression targets.

## Quality gate (this build: **PASSED**)
* Hosts: 154; classes: {'slow_failed@ssh_sim': 22, 'single_account_repeat@ftp_sim': 22, 'multi_account_spray@http_sim': 22, 'slow_failed@http_sim': 22, 'single_account_repeat@ssh_sim': 22, 'slow_failed@ftp_sim': 22, 'no_scenario_recommended': 22}
* Sanity baselines (`quality_report.json`): majority class 0.125; hand-written rule 0.5833; decision tree 0.9583; random forest 0.875 (test accuracy).

## Limitations - read before reporting results
* Labels are a function of the lab simulator (rate limiting, login page) that the recon features reveal by construction, so high accuracy
  shows the data is learnable, **not** that the model will recommend well on real networks.
* Class balance (22 per class) is imposed by the sampler, not a real-world prior. 154 hosts is small; latency features are noisy distractors.
* Only the three approved failed-authentication variants are recommendable; reconnaissance and benign scenarios are not actions here.
* Zeek was not available in the build environment (no package for Ubuntu 24.04). nmap output is real; the schema is tool-agnostic (`scan_tool`).
* Regenerate: `python -m recommendation.build_dataset --approved-by "NAME"` then `python -m recommendation.assemble` (see the project README).
